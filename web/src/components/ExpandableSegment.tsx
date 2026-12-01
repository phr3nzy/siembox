import React, { useRef, useState } from 'react';

export interface ExpandableSegmentProps {
  children: React.ReactNode;
  className?: string;
  align?: 'left' | 'right';
}

export function ExpandableSegment({
  children,
  className = '',
  align = 'left',
}: ExpandableSegmentProps): React.ReactElement {
  const probeRef = useRef<HTMLSpanElement | null>(null);
  const [truncated, setTruncated] = useState(false);

  const checkTruncated = () => {
    const el = probeRef.current;
    if (!el) return;
    setTruncated(el.scrollWidth > el.clientWidth + 1);
  };

  return (
    <span
      className={`sbx-seg-wrap ${align === 'right' ? 'is-end' : ''} ${className}`.trim()}
      data-truncated={truncated ? 'true' : undefined}
      onMouseEnter={checkTruncated}
      onMouseLeave={() => setTruncated(false)}
    >
      <span ref={probeRef} className="sbx-seg-ellipsis">
        {children}
      </span>
      {truncated && (
        <span className="sbx-seg-expanded" aria-hidden="true">
          {children}
        </span>
      )}
    </span>
  );
}
