import Image from "next/image";

const WIDTH = 1060;
const HEIGHT = 960;

/** The kitten pushing its vase over. Decorative: the text next to it carries the message. */
export function Kitten({ className = "", priority = false }: { className?: string; priority?: boolean }) {
  return (
    <div className={`relative ${className}`} aria-hidden="true">
      <Image src="/brand/kitten-waiting.svg" alt="" width={WIDTH} height={HEIGHT} className="h-auto w-full" priority={priority} />
      <Image src="/brand/vase.svg" alt="" width={WIDTH} height={HEIGHT} className="vase absolute inset-0 h-auto w-full" priority={priority} />
    </div>
  );
}
