import { Search, X } from "lucide-react";

interface Props {
  value: string;
  onChange: (value: string) => void;
  onSubmit: (url: string) => void;
  loading: boolean;
}

export default function UrlForm({ value, onChange, onSubmit, loading }: Props) {
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (!loading && value.trim()) onSubmit(value);
      }}
      className="flex flex-col sm:flex-row gap-3"
    >
      <label htmlFor="url-input" className="sr-only">
        Link to check
      </label>
      <div className="relative flex-1 flex items-center">
        <Search
          size={18}
          className="absolute left-3.5 text-muted pointer-events-none"
          aria-hidden="true"
        />
        <input
          id="url-input"
          type="text"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="Paste any URL to inspect safely, e.g. https://login.microsoft.example-auth.com/verify"
          className="w-full font-mono text-sm sm:text-base bg-surface border border-border-strong rounded-lg pl-10 pr-10 py-3.5 text-ink placeholder:text-muted/70 focus:border-brand focus:outline-none"
        />
        {value && (
          <button
            type="button"
            onClick={() => onChange("")}
            aria-label="Clear URL input"
            className="absolute right-2.5 p-1.5 text-muted hover:text-ink rounded-md"
          >
            <X size={16} />
          </button>
        )}
      </div>
      <button
        type="submit"
        disabled={loading || !value.trim()}
        className="bg-brand text-white font-medium rounded-lg px-6 py-3.5 text-sm sm:text-base hover:bg-brand-hover transition-colors disabled:opacity-45 whitespace-nowrap shrink-0"
      >
        {loading ? "Inspecting…" : "Inspect Link"}
      </button>
    </form>
  );
}
