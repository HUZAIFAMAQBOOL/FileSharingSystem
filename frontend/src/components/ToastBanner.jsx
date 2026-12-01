const VARIANT_CLASSES = {
  success: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200",
  error: "border-rose-500/40 bg-rose-500/10 text-rose-200",
  info: "border-sky-500/40 bg-sky-500/10 text-sky-200",
};

export default function ToastBanner({ notice, onDismiss }) {
  if (!notice) return null;
  const variant = VARIANT_CLASSES[notice.type] || VARIANT_CLASSES.info;

  return (
    <div
      role="alert"
      className={`mb-5 flex items-start justify-between gap-3 rounded-xl border px-4 py-3 text-sm ${variant}`}
    >
      <span>{notice.message}</span>
      <button
        type="button"
        onClick={onDismiss}
        className="shrink-0 text-xs font-semibold opacity-75 hover:opacity-100"
      >
        Dismiss
      </button>
    </div>
  );
}
