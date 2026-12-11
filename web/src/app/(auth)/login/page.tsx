"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { ShieldHalf } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

// Public sign-in screen: password-only, with the lock mark and "Console Login"
// title. The subtitle, consent checkbox and lockout hint are intentionally not
// rendered here; this is the source of truth, not a post-render DOM patch.
export default function LoginPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [focused, setFocused] = useState(false);

  useEffect(() => {
    const token = auth.getToken();
    if (token) {
      auth.setToken(token);
      window.location.replace("/function/tasks");
      return;
    }
    api
      .authStatus()
      .then(({ initialized }) => {
        if (!initialized) router.replace("/setup");
      })
      .catch(() => setError("Unable to connect to the backend service"))
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const { token } = await api.login("POJUN", password);
      auth.setToken(token);
      window.location.replace("/function/tasks");
    } catch (e) {
      const err = e as Error & { status?: number };
      if (!err.status) {
        setError("Unable to connect to the backend service. Confirm that it is running.");
      } else if (err.status === 429) {
        setError(err.message || "Too many attempts; the account is temporarily locked. Try again later.");
      } else if (err.status === 403 && err.message.includes("未初始化")) {
        setError("Password is not initialized. Complete the initial setup first.");
      } else if (err.status === 401) {
        setError("Incorrect password.");
      } else {
        setError(err.message || "Sign-in failed. Try again later.");
      }
    } finally {
      setLoading(false);
    }
  }

  if (checking) {
    return (
      <div role="status" className="flex min-h-dvh items-center justify-center text-muted-foreground">
        <div className="flex items-center gap-3">
          <ShieldHalf className="size-5 animate-pulse text-primary" />
          Checking sign-in status…
        </div>
      </div>
    );
  }

  return (
    <div className="relative flex min-h-dvh flex-col items-center justify-center overflow-hidden p-6">
      {/* Background: layered glow + fine grid + bottom fade. Pure CSS, no assets. */}
      <div aria-hidden className="pointer-events-none absolute inset-0">
        <div className="absolute inset-0 bg-background" />
        <div
          className="absolute inset-0 opacity-[0.18]"
          style={{
            backgroundImage:
              "linear-gradient(to right, hsl(var(--border)) 1px, transparent 1px), linear-gradient(to bottom, hsl(var(--border)) 1px, transparent 1px)",
            backgroundSize: "48px 48px",
            maskImage: "radial-gradient(ellipse 75% 65% at 50% 40%, black 20%, transparent 78%)",
            WebkitMaskImage: "radial-gradient(ellipse 75% 65% at 50% 40%, black 20%, transparent 78%)",
          }}
        />
        <div
          className="absolute -top-[30%] left-1/2 h-[60vh] w-[80vw] -translate-x-1/2 rounded-full opacity-[0.07]"
          style={{ background: "radial-gradient(ellipse, hsl(35 90% 55%) 0%, transparent 70%)" }}
        />
        <div
          className="absolute -bottom-[20%] left-1/2 h-[50vh] w-[70vw] -translate-x-1/2 rounded-full opacity-[0.05]"
          style={{ background: "radial-gradient(ellipse, hsl(210 80% 50%) 0%, transparent 70%)" }}
        />
        <div
          className="absolute left-1/2 top-1/2 h-[80vh] w-[60vw] -translate-x-1/2 -translate-y-1/2 rounded-full opacity-[0.04]"
          style={{ background: "radial-gradient(ellipse, hsl(var(--primary)) 0%, transparent 70%)" }}
        />
      </div>

      <div className="relative w-full max-w-sm animate-in fade-in slide-in-from-bottom-6 duration-500">
        <div className="rounded-2xl border bg-card/80 p-8 shadow-xl backdrop-blur-md">
          <div className="mb-8 flex flex-col items-center gap-4 text-center">
            <div className="relative">
              <div
                aria-hidden
                className="absolute -inset-2 rounded-2xl bg-primary/5 blur-md"
                style={{ animation: "pulse 4s cubic-bezier(0.4,0,0.6,1) infinite" }}
              />
              <svg
                aria-hidden
                viewBox="0 0 48 48"
                className="relative size-14 text-primary"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <title>Lock</title>
                <rect x="9" y="20" width="30" height="22" rx="4" />
                <path d="M17 20v-6a7 7 0 0 1 14 0v6" />
                <circle cx="24" cy="31" r="2.5" fill="currentColor" stroke="none" />
              </svg>
            </div>
            <h1 className="font-semibold text-2xl tracking-tight">Console Login</h1>
          </div>

          <form onSubmit={handleSubmit} className="flex flex-col gap-5">
            <div className="space-y-1.5">
              <Label htmlFor="password" className="text-muted-foreground text-xs">
                Password
              </Label>
              <div className="relative">
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  autoFocus
                  autoComplete="current-password"
                  onFocus={() => setFocused(true)}
                  onBlur={() => setFocused(false)}
                  className="border-border/60 pr-10 transition-shadow duration-200"
                />
                <div
                  aria-hidden
                  className={`absolute -bottom-px left-1/2 h-px -translate-x-1/2 bg-primary transition-all duration-300 ${
                    focused ? "w-full opacity-100" : "w-0 opacity-0"
                  }`}
                />
              </div>
            </div>
            {error && <p className="animate-in fade-in slide-in-from-top-1 text-destructive text-sm">{error}</p>}
            <Button
              type="submit"
              className="h-10 w-full font-medium tracking-wide transition-all duration-200 hover:shadow-md"
              disabled={loading || !password}
            >
              {loading ? (
                <span className="flex items-center gap-2">
                  <span className="inline-block size-3 animate-spin rounded-full border-2 border-current border-t-transparent" />
                  Signing in…
                </span>
              ) : (
                "Sign In"
              )}
            </Button>
          </form>
        </div>
      </div>
    </div>
  );
}
