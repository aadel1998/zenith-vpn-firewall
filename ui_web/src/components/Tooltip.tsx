import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Info } from 'lucide-react';

interface TooltipProps {
  content: React.ReactNode;
  children: React.ReactNode;
  side?: 'top' | 'bottom' | 'left' | 'right';
  delayMs?: number;
}

export const Tooltip: React.FC<TooltipProps> = ({
  content,
  children,
  side = 'top',
  delayMs = 160,
}) => {
  const triggerRef = useRef<HTMLSpanElement | null>(null);
  const timerRef = useRef<number | null>(null);
  const [visible, setVisible] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number }>({ top: 0, left: 0 });

  const updatePos = () => {
    const el = triggerRef.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const gap = 8;
    let top = r.top - gap;
    let left = r.left + r.width / 2;

    if (side === 'bottom') {
      top = r.bottom + gap;
    } else if (side === 'left') {
      top = r.top + r.height / 2;
      left = r.left - gap;
    } else if (side === 'right') {
      top = r.top + r.height / 2;
      left = r.right + gap;
    }

    // Clamp horizontally within viewport
    const margin = 12;
    left = Math.max(margin, Math.min(window.innerWidth - margin, left));
    top = Math.max(margin, Math.min(window.innerHeight - margin, top));
    setCoords({ top, left });
  };

  const show = () => {
    if (!content) return;
    if (timerRef.current) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => {
      updatePos();
      setVisible(true);
    }, delayMs);
  };

  const hide = () => {
    if (timerRef.current) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setVisible(false);
  };

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    };
  }, []);

  const transformCls =
    side === 'top'
      ? '-translate-x-1/2 -translate-y-full'
      : side === 'bottom'
      ? '-translate-x-1/2'
      : side === 'left'
      ? '-translate-x-full -translate-y-1/2'
      : '-translate-y-1/2';

  return (
    <>
      <span
        ref={triggerRef}
        onMouseEnter={show}
        onMouseLeave={hide}
        onFocus={show}
        onBlur={hide}
        className="inline-flex items-center"
      >
        {children}
      </span>
      {visible &&
        content &&
        createPortal(
          <div
            role="tooltip"
            style={{ top: coords.top, left: coords.left }}
            className={`fixed z-[100] pointer-events-none px-2.5 py-1.5 rounded-lg bg-slate-950/95 border border-slate-700/80 shadow-xl shadow-black/60 backdrop-blur-md text-[11px] leading-snug text-slate-200 max-w-[260px] ${transformCls}`}
          >
            {content}
          </div>,
          document.body
        )}
    </>
  );
};

interface InfoTipProps {
  text: React.ReactNode;
  side?: 'top' | 'bottom' | 'left' | 'right';
}

export const InfoTip: React.FC<InfoTipProps> = ({ text, side = 'top' }) => (
  <Tooltip content={text} side={side}>
    <span
      tabIndex={0}
      aria-label="More information"
      className="inline-flex items-center justify-center text-slate-500 hover:text-cyan-300 transition-colors cursor-help focus:outline-none"
    >
      <Info className="w-3.5 h-3.5" />
    </span>
  </Tooltip>
);
