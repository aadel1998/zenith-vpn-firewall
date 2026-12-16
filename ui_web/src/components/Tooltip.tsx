import { cloneElement, isValidElement, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Info } from 'lucide-react';

type Side = 'top' | 'bottom' | 'left' | 'right';
interface TooltipProps {
  content: React.ReactNode;
  children: React.ReactNode;
  side?: Side;
  delayMs?: number;
  interactive?: boolean;
}

export function Tooltip({ content, children, side = 'top', delayMs = 160, interactive }: TooltipProps) {
  const id = useId();
  const anchor = useRef<HTMLSpanElement>(null);
  const bubble = useRef<HTMLDivElement>(null);
  const timer = useRef<number | undefined>(undefined);
  const [visible, setVisible] = useState(false);
  const cancel = () => window.clearTimeout(timer.current);
  const hide = () => { cancel(); setVisible(false); };
  const show = () => { cancel(); setVisible(true); };
  const hover = () => { cancel(); timer.current = window.setTimeout(show, delayMs); };
  const leave = () => {
    cancel();
    timer.current = window.setTimeout(() => {
      if (!anchor.current?.contains(document.activeElement)) setVisible(false);
    }, 140);
  };

  useEffect(() => cancel, []);
  useLayoutEffect(() => {
    if (!visible) return;
    const place = () => {
      const box = bubble.current;
      if (!anchor.current || !box) return;
      const r = anchor.current.getBoundingClientRect();
      if (r.bottom < 0 || r.top > innerHeight || r.right < 0 || r.left > innerWidth) {
        hide();
        return;
      }
      const { width, height } = box.getBoundingClientRect();
      const gap = 8;
      let x = r.left + (r.width - width) / 2;
      let y = r.top + (r.height - height) / 2;
      if (side === 'left' || side === 'right') {
        const right = innerWidth - r.right;
        x = (side === 'right' ? right >= width + 16 : r.left < width + 16)
          ? r.right + gap : r.left - gap - width;
      } else {
        const below = innerHeight - r.bottom;
        y = (side === 'bottom' ? below >= height + 16 : r.top < height + 16)
          ? r.bottom + gap : r.top - gap - height;
      }
      box.style.left = Math.max(8, Math.min(x, innerWidth - width - 8)) + 'px';
      box.style.top = Math.max(8, Math.min(y, innerHeight - height - 8)) + 'px';
    };
    const escape = (e: KeyboardEvent) => { if (e.key === 'Escape') hide(); };
    const outside = (e: PointerEvent) => {
      if (!anchor.current?.contains(e.target as Node) && !bubble.current?.contains(e.target as Node)) hide();
    };
    place();
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    document.addEventListener('keydown', escape);
    document.addEventListener('pointerdown', outside);
    return () => {
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
      document.removeEventListener('keydown', escape);
      document.removeEventListener('pointerdown', outside);
    };
  }, [visible, side, content]);

  const child = isValidElement<React.HTMLAttributes<HTMLElement>>(children) && typeof children.type === 'string'
    ? cloneElement(children, { 'aria-describedby': id }) : children;
  return (
    <>
      <span ref={anchor} onMouseEnter={hover} onMouseLeave={leave} onFocus={show} onBlur={hide}
        onClick={interactive ? e => { e.preventDefault(); e.stopPropagation(); show(); } : hide}
        className="inline-flex items-center">
        {child}
      </span>
      {content && createPortal(
        <div id={id} ref={bubble} hidden={!visible} role="tooltip" onMouseEnter={cancel} onMouseLeave={leave}
          className="fixed z-[100] max-w-[min(320px,calc(100vw-16px))] rounded-lg border border-slate-600 bg-slate-950 px-3 py-2 text-xs leading-5 text-slate-100 shadow-xl wrap-anywhere">
          {content}
        </div>, document.body)}
    </>
  );
}

export function InfoTip({ text, side = 'top' }: { text: React.ReactNode; side?: Side }) {
  return (
    <Tooltip content={text} side={side} interactive>
      <span role="button" tabIndex={0} aria-label="Show tip"
        onKeyDown={e => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            e.currentTarget.click();
          }
        }}
        className="inline-flex items-center justify-center size-5 rounded-full text-slate-400 hover:text-cyan-300 cursor-help">
        <Info className="size-4" aria-hidden="true" />
      </span>
    </Tooltip>
  );
}
