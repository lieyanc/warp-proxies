import { TriangleAlertIcon } from "lucide-react"

import { useApp } from "@/store/app"
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"

export function MigrationNotice() {
  const status = useApp((s) => s.status)
  if (!status?.upgrade_blocked) return null

  function navigate(to: "accounts" | "security") {
    const app = useApp.getState()
    app.setUpdateDialogOpen(false)
    if (to === "accounts") app.setPage(to)
    else app.openSettings(to)
  }

  return (
    <Alert variant="warning">
      <TriangleAlertIcon />
      <AlertTitle>Migration required before updating</AlertTitle>
      <AlertDescription className="whitespace-pre-line">{status.upgrade_blocked}</AlertDescription>
      <AlertAction>
        {status.account_migration_required && (
          <Button size="sm" variant="outline" onClick={() => navigate("accounts")}>Accounts</Button>
        )}
        {Boolean(status.clash_api_port) && (
          <Button size="sm" variant="outline" onClick={() => navigate("security")}>Clash settings</Button>
        )}
      </AlertAction>
    </Alert>
  )
}
