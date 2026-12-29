import { useMemo } from "react"

import type { Account } from "@/lib/types"
import { getSelectableFixedAccounts } from "@/store/app"
import { SelectGroup, SelectItem } from "@/components/ui/select"

// Editing a settings field or refreshing the current outbound should not
// rebuild the entire fixed-node list.
export function useFixedAccountOptions(accounts: Account[]) {
  return useMemo(() => {
    const selectable = getSelectableFixedAccounts(accounts)
    const items = [
      { value: "__auto__", label: selectable.length ? "First enabled account" : "No enabled MASQUE accounts" },
      ...selectable.map((a) => ({ value: a.id, label: a.name })),
    ]
    const options = (
      <SelectGroup>
        {items.map((item) => (
          <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
        ))}
      </SelectGroup>
    )
    return { items, options, selectable }
  }, [accounts])
}
