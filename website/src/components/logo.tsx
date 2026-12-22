import Image from "next/image";
import Link from "next/link";

/** The kitten's head. The small drawing drops the whiskers so it stays clear at icon sizes. */
export function LogoMark({ size = 32, className = "" }: { size?: number; className?: string }) {
  return (
    <Image
      src={size > 40 ? "/brand/mark.svg" : "/brand/mark-small.svg"}
      alt=""
      width={size}
      height={size}
      className={`shrink-0 ${className}`}
    />
  );
}

export function Logo() {
  return (
    <Link href="/" className="flex shrink-0 items-center gap-2.5 rounded-full" aria-label="Chaos Kitten home">
      <LogoMark size={36} />
      <span className="text-[17px] font-semibold tracking-tight text-fg">Chaos Kitten</span>
    </Link>
  );
}
