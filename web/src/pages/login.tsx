import { useState, type FormEvent } from "react"
import { RadioIcon } from "lucide-react"

import { useApp } from "@/store/app"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { Spinner } from "@/components/ui/spinner"
import { ModeToggle } from "@/components/mode-toggle"

export function LoginPage() {
  const login = useApp((s) => s.login)

  const [user, setUser] = useState("admin")
  const [pass, setPass] = useState("")
  const [showPass, setShowPass] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (!user.trim() || !pass) {
      setError("Enter both username and password.")
      return
    }
    setBusy(true)
    setError("")
    try {
      await login(user.trim(), pass)
    } catch {
      setError("Invalid username or password.")
      setBusy(false)
    }
  }

  const invalid = Boolean(error)

  return (
    <main className="relative flex min-h-svh items-center justify-center overflow-hidden bg-background p-4">
      <div aria-hidden className="brand-glow pointer-events-none absolute inset-0" />

      <div className="absolute top-4 right-4">
        <ModeToggle />
      </div>

      <div className="relative flex w-full max-w-sm flex-col gap-4 animate-in fade-in-0 zoom-in-95 slide-in-from-bottom-2 duration-300">
        <Card className="shadow-lg">
          <CardHeader>
            <div className="mb-2 flex size-10 items-center justify-center rounded-xl bg-brand text-white shadow-xs">
              <RadioIcon className="size-5" />
            </div>
            <CardTitle className="text-lg">WARP Proxies</CardTitle>
            <CardDescription>Sign in to manage your Cloudflare WARP MASQUE proxy pool.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={onSubmit}>
              <FieldGroup>
                <Field data-invalid={invalid || undefined}>
                  <FieldLabel htmlFor="loginUser">Username</FieldLabel>
                  <Input
                    id="loginUser"
                    autoComplete="username"
                    placeholder="admin"
                    value={user}
                    disabled={busy}
                    aria-invalid={invalid || undefined}
                    autoFocus
                    onChange={(e) => {
                      setUser(e.target.value)
                      if (error) setError("")
                    }}
                  />
                </Field>

                <Field data-invalid={invalid || undefined}>
                  <FieldLabel htmlFor="loginPass">Password</FieldLabel>
                  <InputGroup>
                    <InputGroupInput
                      id="loginPass"
                      type={showPass ? "text" : "password"}
                      autoComplete="current-password"
                      placeholder="Enter password"
                      value={pass}
                      disabled={busy}
                      aria-invalid={invalid || undefined}
                      onChange={(e) => {
                        setPass(e.target.value)
                        if (error) setError("")
                      }}
                    />
                    <InputGroupAddon align="inline-end">
                      <InputGroupButton
                        type="button"
                        aria-label={showPass ? "Hide password" : "Show password"}
                        onClick={() => setShowPass((v) => !v)}
                      >
                        {showPass ? "Hide" : "Show"}
                      </InputGroupButton>
                    </InputGroupAddon>
                  </InputGroup>
                  {error && <FieldDescription className="text-destructive">{error}</FieldDescription>}
                </Field>

                <Button type="submit" className="w-full" disabled={busy}>
                  {busy && <Spinner data-icon="inline-start" />}
                  {busy ? "Signing in…" : "Sign in"}
                </Button>
              </FieldGroup>
            </form>
          </CardContent>
        </Card>
      </div>
    </main>
  )
}
