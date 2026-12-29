import { useEffect } from "react"

import { useApp } from "@/store/app"
import { useUpdate } from "@/store/update"
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { UpdateStatusCard } from "@/components/update-panel"

export function UpdateDialog() {
  const open = useApp((s) => s.updateDialogOpen)
  const setOpen = useApp((s) => s.setUpdateDialogOpen)
  const openSettings = useApp((s) => s.openSettings)

  useEffect(() => {
    if (open) {
      void useUpdate.getState().loadStatus(true)
      void useApp.getState().loadVersion()
    }
  }, [open])

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Software Update</DialogTitle>
          <DialogDescription>
            Verify SHA256SUMS, inspect Conventional Commits release notes, and apply atomic updates with automatic rollback protection.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <UpdateStatusCard
            onOpenPolicy={() => {
              setOpen(false)
              openSettings("updates")
            }}
          />
        </DialogBody>
      </DialogContent>
    </Dialog>
  )
}
