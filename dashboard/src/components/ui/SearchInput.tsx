import { SearchField } from "@/components/base/search-field/search-field";

/** BoardUI search field: a clear button, and Escape clears it. */
export function SearchInput({
  value,
  onChange,
  label,
  placeholder,
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  label: string;
  placeholder?: string;
  className?: string;
}) {
  return (
    <SearchField
      value={value}
      onChange={onChange}
      aria-label={label}
      placeholder={placeholder ?? label}
      shape="rounded"
      {...(className ? { className } : {})}
    />
  );
}
