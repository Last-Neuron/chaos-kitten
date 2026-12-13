import Image from "next/image";
import Link from "next/link";

export function LogoMark({ size = 32, className }: { size?: number; className?: string }) {
  return (
    <Image
      src={size > 48 ? "/brand/logo-256.webp" : "/brand/logo-96.webp"}
      width={size}
      height={size}
      alt=""
      className={className}
      loading="eager"
    />
  );
}

export function Logo() {
  return (
    <Link href="/" className="group flex shrink-0 items-center gap-2.5 rounded-lg" aria-label="Chaos Kitten home">
      <LogoMark size={32} className="transition-transform duration-300 group-hover:-rotate-6" />
      <span className="text-[15px] font-semibold tracking-tight text-fg">Chaos Kitten</span>
    </Link>
  );
}
