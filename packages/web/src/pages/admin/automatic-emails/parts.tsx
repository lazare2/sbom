import { useEffect, useRef, useState } from "react";
import type { EmailPreview } from "@sbom/shared";
import { Button, ErrorBanner, LoadingBlock, Modal } from "../../../components/ui.tsx";
import { useEmailPreview, useSendEmailTest, type PreviewInput } from "../../../lib/automaticEmails.ts";

/** An on/off switch, for what takes effect at once. */
export function Switch({ on, onChange, label, disabled = false }: { on: boolean; onChange: (on: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        onChange(!on);
      }}
      className={`inline-flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${on ? "bg-accent" : "bg-border-strong"}`}
    >
      <span className={`size-4 rounded-full bg-white shadow-sm transition-transform ${on ? "translate-x-4" : ""}`} />
    </button>
  );
}

/** Two or three exclusive choices side by side. */
export function Choice<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: Array<{ value: T; label: string }>; label: string }) {
  return (
    <span role="radiogroup" aria-label={label} className="inline-flex overflow-hidden rounded-md border border-border-strong">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={`px-2.5 py-1 text-xs transition-colors ${value === o.value ? "bg-accent-subtle font-semibold text-accent" : "text-text-muted hover:bg-bg-subtle"}`}
        >
          {o.label}
        </button>
      ))}
    </span>
  );
}

/**
 * The email itself, in a frame of its own so that its styles and the platform's never mix. The frame
 * runs no scripts; it shares the origin only so that its height can be read.
 */
export function EmailFrame({ preview }: { preview: EmailPreview }) {
  const frame = useRef<HTMLIFrameElement>(null);
  const [height, setHeight] = useState(400);
  const fit = () => {
    const body = frame.current?.contentDocument?.body;
    if (body) setHeight(body.scrollHeight + 4);
  };
  useEffect(() => {
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  }, []);
  return (
    <div className="space-y-2 rounded-lg bg-bg-subtle p-3">
      <p className="text-xs break-words text-text-muted">
        <b>Subject:</b> {preview.subject}
      </p>
      <iframe
        ref={frame}
        title="Email preview"
        sandbox="allow-same-origin allow-popups"
        srcDoc={preview.html}
        onLoad={fit}
        style={{ height }}
        className="w-full rounded border border-border-base bg-white"
      />
      {preview.attachments.length > 0 ? <p className="text-xs text-text-muted">Attachment: {preview.attachments.join(", ")}</p> : null}
    </div>
  );
}

export function PreviewModal({ input, title, onClose }: { input: PreviewInput; title: string; onClose: () => void }) {
  const preview = useEmailPreview(input);
  return (
    <Modal open onClose={onClose} title={title} wide footer={<Button onClick={onClose}>Close</Button>}>
      {preview.data ? <EmailFrame preview={preview.data} /> : preview.error ? <ErrorBanner error={preview.error} /> : <LoadingBlock />}
      {preview.data?.example ? <p className="mt-2 text-xs text-text-faint">Shown with example data.</p> : null}
    </Modal>
  );
}

export type TestState = ReturnType<typeof useSendEmailTest>;

/** What became of "Send test to me". */
export function TestResult({ test }: { test: TestState }) {
  if (test.error) return <ErrorBanner error={test.error} />;
  if (!test.data) return null;
  return (
    <p role="status" className="rounded-md border border-ok/40 bg-ok-subtle px-3 py-2 text-xs text-ok">
      Test sent to {test.data.address}.
    </p>
  );
}
