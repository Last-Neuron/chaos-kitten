import type { ComponentType, ReactNode } from "react";

import { Tab, TabList, TabPanel, Tabs as BoardTabs } from "@/components/base/tabs/tabs";

import { cn } from "../../lib/cn";

export interface TabItem<T extends string> {
  id: T;
  label: string;
  icon?: ComponentType<{ className?: string }>;
  count?: number | null;
}

/** BoardUI tabs with their panel: arrow keys, Home and End move between tabs. */
export function Tabs<T extends string>({
  items,
  value,
  onChange,
  label,
  className,
  children,
}: {
  items: TabItem<T>[];
  value: T;
  onChange: (id: T) => void;
  label: string;
  className?: string;
  /** The selected tab's content. */
  children: ReactNode;
}) {
  return (
    <BoardTabs
      selectedKey={value}
      onSelectionChange={(key) => {
        const next = items.find((i) => i.id === key);
        if (next && next.id !== value) onChange(next.id);
      }}
      className={cn("gap-0", className)}
    >
      <TabList aria-label={label} className="overflow-x-auto px-3 [scrollbar-width:none]">
        {items.map((item) => (
          <Tab key={item.id} id={item.id} {...(item.icon ? { icon: item.icon } : {})} count={item.count ?? null} className="py-3">
            {item.label}
          </Tab>
        ))}
      </TabList>
      <TabPanel id={value}>{children}</TabPanel>
    </BoardTabs>
  );
}
