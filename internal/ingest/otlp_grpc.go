package ingest

import (
	"context"
	"errors"
	"log"
	"runtime/debug"
	"time"

	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type grpcTenantCtxKey struct{}

// NewOTLPGRPCServer constructs a gRPC server registering OTLP Collector Logs, Trace,
// and Metrics services with panic recovery, stream/keepalive bounds, bearer-token auth, and 16 MiB message limits.
func NewOTLPGRPCServer(sink Sink, tenants *tenant.Service, metaStore *meta.Store) *grpc.Server {
	srv := grpc.NewServer(
		grpc.MaxRecvMsgSize(MaxIngestBodyBytes),
		grpc.MaxConcurrentStreams(256),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle:     5 * time.Minute,
			MaxConnectionAge:      30 * time.Minute,
			MaxConnectionAgeGrace: 10 * time.Second,
			Time:                  2 * time.Minute,
			Timeout:               20 * time.Second,
		}),
		grpc.ChainUnaryInterceptor(
			otlpUnaryRecoveryInterceptor(),
			otlpUnaryAuthInterceptor(tenants, metaStore),
		),
	)
	collogspb.RegisterLogsServiceServer(srv, &otlpLogsGRPCServer{sink: sink})
	coltracepb.RegisterTraceServiceServer(srv, &otlpTraceGRPCServer{sink: sink})
	colmetricspb.RegisterMetricsServiceServer(srv, &otlpMetricsGRPCServer{sink: sink})
	return srv
}

func otlpUnaryRecoveryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("ingest: grpc panic recovered in %s: %v\n%s", info.FullMethod, r, debug.Stack())
				err = status.Error(codes.Internal, "internal server error")
			}
		}()
		return handler(ctx, req)
	}
}

func otlpUnaryAuthInterceptor(tenants *tenant.Service, metaStore *meta.Store) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		var msgBytes int64
		if pm, ok := req.(proto.Message); ok {
			msgBytes = int64(proto.Size(pm))
			if msgBytes > MaxIngestBodyBytes {
				return nil, status.Error(codes.ResourceExhausted, errPayloadTooLarge.Error())
			}
		}

		tenantID := "default"
		if tenants != nil {
			md, ok := metadata.FromIncomingContext(ctx)
			if !ok {
				return nil, status.Error(codes.Unauthenticated, "missing authorization metadata")
			}
			vals := md.Get("authorization")
			if len(vals) == 0 {
				return nil, status.Error(codes.Unauthenticated, "missing authorization bearer token")
			}
			p, err := tenants.VerifyAPIKey(ctx, vals[0])
			if err != nil {
				if errors.Is(err, tenant.ErrUnauthorized) {
					return nil, status.Error(codes.Unauthenticated, "unauthorized")
				}
				return nil, status.Error(codes.Internal, "authentication failure")
			}
			if !p.CanIngest() {
				return nil, status.Error(codes.PermissionDenied, "api key scope cannot ingest")
			}
			tenantID = p.TenantID

			var diskBytes int64
			if metaStore != nil {
				var err error
				diskBytes, err = metaStore.TenantStorageBytes(ctx, tenantID)
				if err != nil {
					return nil, status.Error(codes.Internal, "failed to read storage usage")
				}
			}
			if err := tenants.AllowIngest(tenantID, msgBytes, diskBytes); err != nil {
				if errors.Is(err, tenant.ErrQuotaExceeded) || errors.Is(err, tenant.ErrRateLimited) {
					return nil, status.Error(codes.ResourceExhausted, err.Error())
				}
				return nil, status.Error(codes.Internal, err.Error())
			}
		}

		ctx = context.WithValue(ctx, grpcTenantCtxKey{}, tenantID)
		return handler(ctx, req)
	}
}

func tenantIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(grpcTenantCtxKey{}).(string); ok && v != "" {
		return v
	}
	return "default"
}

func mapGRPCIngestError(err error) error {
	if isBackpressureError(err) {
		return status.Error(codes.ResourceExhausted, err.Error())
	}
	return status.Error(codes.Internal, err.Error())
}

type otlpLogsGRPCServer struct {
	collogspb.UnimplementedLogsServiceServer
	sink Sink
}

func (s *otlpLogsGRPCServer) Export(ctx context.Context, req *collogspb.ExportLogsServiceRequest) (*collogspb.ExportLogsServiceResponse, error) {
	tenantID := tenantIDFromContext(ctx)
	rows := ConvertOTLPLogs(tenantID, req, time.Now())
	if len(rows) > 0 && s.sink != nil {
		if err := s.sink.IngestLogs(ctx, tenantID, rows); err != nil {
			return nil, mapGRPCIngestError(err)
		}
	}
	return &collogspb.ExportLogsServiceResponse{}, nil
}

type otlpTraceGRPCServer struct {
	coltracepb.UnimplementedTraceServiceServer
	sink Sink
}

func (s *otlpTraceGRPCServer) Export(ctx context.Context, req *coltracepb.ExportTraceServiceRequest) (*coltracepb.ExportTraceServiceResponse, error) {
	tenantID := tenantIDFromContext(ctx)
	rows := ConvertOTLPTraces(tenantID, req, time.Now())
	if len(rows) > 0 && s.sink != nil {
		if err := s.sink.IngestSpans(ctx, tenantID, rows); err != nil {
			return nil, mapGRPCIngestError(err)
		}
	}
	return &coltracepb.ExportTraceServiceResponse{}, nil
}

type otlpMetricsGRPCServer struct {
	colmetricspb.UnimplementedMetricsServiceServer
	sink Sink
}

func (s *otlpMetricsGRPCServer) Export(ctx context.Context, req *colmetricspb.ExportMetricsServiceRequest) (*colmetricspb.ExportMetricsServiceResponse, error) {
	tenantID := tenantIDFromContext(ctx)
	rows := ConvertOTLPMetrics(tenantID, req, time.Now())
	if len(rows) > 0 && s.sink != nil {
		if err := s.sink.IngestMetrics(ctx, tenantID, rows); err != nil {
			return nil, mapGRPCIngestError(err)
		}
	}
	return &colmetricspb.ExportMetricsServiceResponse{}, nil
}
