import{r as e}from"./rolldown-runtime-BLXQ4ufn.js";import{i as t,t as n}from"./react-vendor-D0RUMPTR.js";import{Gt as r,Ht as i,I as a,It as o,V as s,Wt as c,_ as l,b as u,f as d,k as f,m as p,p as m,pt as h,t as g,v as _,x as v,y}from"./shared-BAPd4hbi.js";import"./index-C2VRJcUs.js";var b=e(t(),1),x=n(),S=[{id:`otel`,label:`OTel Collector`},{id:`sdk`,label:`Go / Node OTLP`},{id:`ci_scans`,label:`CI Scans`},{id:`curl`,label:`cURL NDJSON`},{id:`vector`,label:`Vector`},{id:`rsyslog`,label:`Syslog (rsyslog)`}];function C(){return typeof window<`u`&&window.location?.origin&&window.location.origin!==`null`?window.location.origin.replace(/\/+$/,``):`http://localhost:8080`}function w({api:e,principal:t,isDemo:n,initialSnippet:w=`otel`,onSyncRoute:T,onOpenAuthModal:E,onOpenWizard:D}){let[O,k]=(0,b.useState)(null),[A,j]=(0,b.useState)(!0),[M,N]=(0,b.useState)(null),[P,F]=(0,b.useState)(w),{isCopied:I,copy:L}=p();(0,b.useEffect)(()=>{F(w)},[w]),(0,b.useEffect)(()=>{r({view:`onboarding`,tenantId:t?.tenant_id??`demo`,isDemo:n,scope:t?.scope??`readonly_demo`,role:t?.role}),c({kind:`view`,name:`onboarding.active`,detail:{snippetTab:P,isDemo:n}})},[t?.tenant_id,t?.scope,t?.role,n,P]);let R=(0,b.useCallback)(async t=>{j(!0);try{let n=await e.listKeys({signal:t});t.aborted||k(n.keys??[])}catch{t.aborted||k([])}finally{t.aborted||j(!1)}},[e]);(0,b.useEffect)(()=>{if(n){k([]),j(!1);return}let e=new AbortController;return R(e.signal),()=>e.abort()},[n,R]);let z=C(),B=(0,b.useMemo)(()=>{try{return new URL(z)}catch{return new URL(`http://localhost:8080`)}},[z]),V=B.port?B.host:`${B.hostname}:443`,H=`${z.replace(/^http/,`ws`)}/api/v1/stream`,U=M??`sbx_ing_YOUR_SCOPED_INGEST_KEY`,W=(0,b.useMemo)(()=>({otel:{title:`otel-collector-config.yaml`,lang:`yaml`,code:`exporters:
  otlphttp/siembox:
    endpoint: ${z}
    compression: gzip
    headers:
      Authorization: "Bearer ${U}"

service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp/siembox]
    logs:
      receivers: [otlp, filelog]
      processors: [batch]
      exporters: [otlphttp/siembox]
    metrics:
      receivers: [otlp, hostmetrics]
      processors: [batch]
      exporters: [otlphttp/siembox]`},sdk:{title:`OpenTelemetry SDK environment`,lang:`bash`,code:`# Standard OpenTelemetry SDK environment variables (Go, Node.js, Python, Rust)
export OTEL_SERVICE_NAME="checkout-api"
export OTEL_EXPORTER_OTLP_PROTOCOL="http/protobuf"
export OTEL_EXPORTER_OTLP_ENDPOINT="${z}"
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer ${U}"

# Go Siembox SDK quick client
# import "github.com/phr3nzy/siembox/pkg/sdk"
# cli := sdk.New("${z}", "${U}")`},curl:{title:`NDJSON HTTP ingest`,lang:`bash`,code:`curl -fsSL -X POST "${z}/api/v1/ingest/ndjson" \\
  -H "Authorization: Bearer ${U}" \\
  -H "Content-Type: application/x-ndjson" \\
  --data-binary $'{"service":"edge-waf","severity":"WARN","body":"Blocked SQLi probe","src_ip":"198.51.100.7"}\\n'`},vector:{title:`vector.toml`,lang:`toml`,code:`[sinks.siembox]
type = "http"
inputs = ["host_logs", "kubernetes_logs"]
uri = "${z}/api/v1/ingest/ndjson"
encoding.codec = "json"
framing.method = "newline_delimited"
compression = "gzip"
request.headers.Authorization = "Bearer ${U}"`},rsyslog:{title:`/etc/rsyslog.d/60-siembox.conf`,lang:`bash`,code:`module(load="omhttp")

action(
  type="omhttp"
  server="${B.hostname}"
  serverport="${B.port||(B.protocol===`https:`?`443`:`80`)}"
  usehttps="${B.protocol===`https:`?`on`:`off`}"
  restpath="api/v1/ingest/syslog"
  httpheaders=["Authorization: Bearer ${U}"]
  template="RSYSLOG_SyslogProtocol23Format"
)`}}),[z,B.hostname,B.port,B.protocol,U]),G=(e,t)=>{L(t,e),c({kind:`action`,name:`onboarding.copy`,detail:{target:e}})},K=P===`ci_scans`?null:W[P];return(0,x.jsxs)(`div`,{style:{display:`flex`,flexDirection:`column`,gap:14,minWidth:0},children:[(0,x.jsx)(g,{title:`Onboarding`,actions:D?(0,x.jsxs)(`button`,{type:`button`,className:`sbx-btn`,onClick:D,children:[(0,x.jsx)(h,{size:12}),` Guided Setup`]}):void 0}),(0,x.jsxs)(`div`,{className:`sbx-panel`,children:[(0,x.jsx)(`div`,{className:`sbx-panel-header`,children:(0,x.jsx)(`span`,{className:`sbx-panel-title`,children:`Workspace & endpoints`})}),(0,x.jsxs)(`div`,{className:`sbx-panel-body`,style:{display:`grid`,gridTemplateColumns:`repeat(auto-fit, minmax(min(210px, 100%), 1fr))`,gap:12},children:[(0,x.jsxs)(`div`,{style:{display:`grid`,gap:4},children:[(0,x.jsx)(`span`,{className:`sbx-kpi-label`,children:`Tenant`}),(0,x.jsx)(`span`,{className:`mono`,style:{fontSize:13,fontWeight:600},children:t?.tenant_id??`demo`})]}),(0,x.jsxs)(`div`,{style:{display:`grid`,gap:4,justifyItems:`start`},children:[(0,x.jsx)(`span`,{className:`sbx-kpi-label`,children:`Scope`}),(0,x.jsx)(`span`,{className:`sbx-badge ${n?`sbx-badge-high`:`sbx-badge-low`} mono`,children:t?.scope??`readonly_demo`})]}),(0,x.jsxs)(`div`,{style:{display:`grid`,gap:4,minWidth:0},children:[(0,x.jsx)(`span`,{className:`sbx-kpi-label`,children:`OTLP / HTTP ingest`}),(0,x.jsxs)(`div`,{style:{display:`flex`,alignItems:`center`,gap:6,flexWrap:`wrap`,minWidth:0},children:[(0,x.jsx)(`code`,{className:`mono sbx-wrap-anywhere`,style:{fontSize:12},children:z}),(0,x.jsxs)(`button`,{type:`button`,className:`sbx-btn sbx-btn-xs`,"aria-label":I(`ep-http`)?`Copied OTLP HTTP endpoint`:`Copy OTLP HTTP endpoint`,onClick:()=>G(`ep-http`,z),children:[I(`ep-http`)?(0,x.jsx)(a,{size:11}):(0,x.jsx)(s,{size:11}),I(`ep-http`)?`Copied`:`Copy`]})]})]}),(0,x.jsxs)(`div`,{style:{display:`grid`,gap:4,minWidth:0},children:[(0,x.jsx)(`span`,{className:`sbx-kpi-label`,children:`gRPC & WebSocket`}),(0,x.jsxs)(`div`,{style:{display:`flex`,alignItems:`center`,gap:6,flexWrap:`wrap`,minWidth:0},children:[(0,x.jsx)(`code`,{className:`mono sbx-wrap-anywhere`,style:{fontSize:12},children:V}),(0,x.jsxs)(`button`,{type:`button`,className:`sbx-btn sbx-btn-xs`,"aria-label":I(`ep-grpc`)?`Copied gRPC endpoint`:`Copy gRPC endpoint`,onClick:()=>G(`ep-grpc`,V),children:[I(`ep-grpc`)?(0,x.jsx)(a,{size:11}):(0,x.jsx)(s,{size:11}),I(`ep-grpc`)?`Copied`:`Copy`]}),(0,x.jsxs)(`button`,{type:`button`,className:`sbx-btn sbx-btn-xs`,"aria-label":I(`ep-ws`)?`Copied WS stream URL`:`Copy WS stream URL`,onClick:()=>G(`ep-ws`,H),children:[I(`ep-ws`)?(0,x.jsx)(a,{size:11}):(0,x.jsx)(s,{size:11}),I(`ep-ws`)?`Copied WS`:`Copy WS`]})]})]})]})]}),(0,x.jsxs)(`div`,{className:`sbx-panel sbx-section-dim`,"data-refreshing":A&&O!==null?`true`:`false`,children:[(0,x.jsxs)(`div`,{className:`sbx-panel-header`,children:[(0,x.jsx)(`span`,{className:`sbx-panel-title`,children:`API keys`}),A&&(0,x.jsx)(f,{label:`Loading`})]}),(0,x.jsx)(`div`,{className:`sbx-panel-body`,children:(0,x.jsx)(m,{api:e,isDemo:n,canAdmin:!n,canManageOwners:!n,keys:O,onKeysChange:k,onOpenAuthModal:E,onMintedKey:N,defaultKeyName:`prod-collector-01`})})]}),(0,x.jsx)(`div`,{className:`sbx-panel`,children:(0,x.jsxs)(l,{value:P,onValueChange:(e,t)=>{e&&i(t,{label:`Switch onboarding snippet tab`})&&(F(e),T?.(e),c({kind:`action`,name:`onboarding.snippet_tab`,detail:{tab:e}}))},children:[(0,x.jsxs)(`div`,{className:`sbx-panel-header`,style:{flexWrap:`wrap`,gap:8},children:[(0,x.jsxs)(y,{"aria-label":`Ingestion snippet platforms`,children:[S.map(e=>(0,x.jsx)(v,{value:e.id,children:e.label},e.id)),(0,x.jsx)(_,{})]}),K&&(0,x.jsxs)(`button`,{type:`button`,className:`sbx-btn sbx-btn-xs`,"aria-label":I(P)?`Copied Config snippet`:`Copy Config snippet`,onClick:()=>G(P,K.code),children:[I(P)?(0,x.jsx)(a,{size:12}):(0,x.jsx)(s,{size:12}),I(P)?`Copied Snippet`:`Copy Config`]})]}),S.map(e=>(0,x.jsx)(u,{value:e.id,className:`sbx-panel-body`,children:e.id===`ci_scans`?(0,x.jsx)(d,{tokenPlaceholder:U,baseUrl:z}):(0,x.jsxs)(x.Fragment,{children:[(0,x.jsx)(`div`,{className:`mono`,style:{fontSize:11.5,color:`var(--text-secondary)`,marginBottom:8},children:W[e.id].title}),(0,x.jsx)(`pre`,{className:`sbx-pre`,dangerouslySetInnerHTML:{__html:o(W[e.id].lang,W[e.id].code)}})]})},e.id))]})})]})}export{w as OnboardingView};