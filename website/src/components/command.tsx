import { CopyButton } from "./copy-button";

type CommandProps = {
  command: string;
  label?: string;
  className?: string;
  /** Optional comment shown after the command (not copied). */
  comment?: string;
};

/** A single shell command with a prompt and a copy button. */
export function Command({ command, label, className = "", comment }: CommandProps) {
  return (
    <div
      className={`flex items-center gap-3 rounded-[14px] border border-line bg-code py-1.5 pr-1.5 pl-4 font-mono text-[13.5px] ${className}`}
    >
      <span className="text-subtle select-none" aria-hidden="true">
        $
      </span>
      <code className="min-w-0 flex-1 overflow-x-auto py-1.5 whitespace-nowrap text-fg [scrollbar-width:none]">
        {command}
        {comment ? <span className="text-subtle"> {comment}</span> : null}
      </code>
      <CopyButton text={command} label={label ?? `Copy command: ${command}`} />
    </div>
  );
}
