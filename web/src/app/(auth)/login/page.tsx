"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  AlertTriangle,
  ArrowLeft,
  Eye,
  EyeOff,
  Loader2,
  Shield,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogClose, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import {
  firebaseSendPasswordReset,
  firebaseSignIn,
  firebaseSignUp,
  isFirebaseConfigured,
} from "@/lib/firebase-auth";
import { platformApi } from "@/lib/platform-api";

const HERO_SLIDES = [
  {
    title: "Autonomous SecOps Starts Here",
    description:
      "Orchestrate penetration tests, triage verified findings, and keep security teams aligned from a unified SOM-SCAN console.",
    tagline: "Empower Teams with Smarter Security Insights",
  },
  {
    title: "45+ Red-Team Toolkits Ready",
    description:
      "Run scoped reconnaissance, automated vulnerability scanning, and browser verification with self-healing toolchain installs.",
    tagline: "Continuous Offense-Informed Defense",
  },
  {
    title: "Isolated Workspaces & Telemetry",
    description:
      "Inspect live agent execution, HTTP traffic recordings, and precise token billing inside each isolated operator account.",
    tagline: "Scoped, Audited & Enterprise-Grade",
  },
] as const;

const REMEMBER_IDENTIFIER_KEY = "somscan_remember_identifier";

export default function LoginPage() {
  const router = useRouter();
  const firebaseEnabled = isFirebaseConfigured();
  const [authTab, setAuthTab] = useState<"signin" | "signup" | "reset">("signin");
  const [username, setUsername] = useState("SOM-SCAN");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [activeSlide, setActiveSlide] = useState(0);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [agreed, setAgreed] = useState(false);
  const [termsOpen, setTermsOpen] = useState(false);
  const [readToEnd, setReadToEnd] = useState(false);
  const termsBodyRef = useRef<HTMLDivElement>(null);

  // Scroll to the bottom of the terms (including when everything fits without scrolling) to unlock "Agree".
  function handleTermsScroll() {
    const el = termsBodyRef.current;
    if (!el) return;
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 8) setReadToEnd(true);
  }

  useEffect(() => {
    if (!termsOpen) return;
    // Reset on open, and cover the case where the content is shorter than one screen and never fires a scroll.
    setReadToEnd(false);
    const el = termsBodyRef.current;
    if (el && el.scrollHeight <= el.clientHeight + 8) setReadToEnd(true);
  }, [termsOpen]);

  useEffect(() => {
    const saved = typeof window !== "undefined" ? localStorage.getItem(REMEMBER_IDENTIFIER_KEY) : null;
    if (saved) {
      if (firebaseEnabled) {
        setEmail(saved);
      } else {
        setUsername(saved);
      }
      setRememberMe(true);
    }
  }, [firebaseEnabled]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setActiveSlide((prev) => (prev + 1) % HERO_SLIDES.length);
    }, 6500);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    // Already signed in — go straight to the main UI (static export has no middleware to do this redirect).
    const token = auth.getToken();
    if (token) {
      // localStorage may still hold credentials while the cookie is gone. Sync first, then start a fresh request,
      // so a server-side guard or route cache cannot bounce the redirect back to the login page still in its checking state.
      auth.setToken(token);
      window.location.replace("/function/tasks");
      return;
    }
    if (firebaseEnabled) {
      setChecking(false);
      return;
    }
    api
      .authStatus()
      .then(({ initialized }) => {
        if (!initialized) router.replace("/setup");
      })
      .catch(() => setError(t("Unable to connect to the backend service")))
      .finally(() => setChecking(false));
  }, [router, firebaseEnabled]);

  function persistRememberedIdentifier(identifier: string) {
    if (typeof window === "undefined") return;
    if (rememberMe && identifier.trim()) {
      localStorage.setItem(REMEMBER_IDENTIFIER_KEY, identifier.trim());
    } else {
      localStorage.removeItem(REMEMBER_IDENTIFIER_KEY);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!agreed && authTab !== "reset") {
      setError(t("Please read and agree to the Terms of Use first"));
      return;
    }
    setLoading(true);
    setError("");
    setNotice("");
    try {
      if (firebaseEnabled) {
        if (authTab === "reset") {
          await firebaseSendPasswordReset(email.trim());
          setNotice("Password reset email sent. Check your inbox.");
          setAuthTab("signin");
          return;
        }
        const identifier = email.trim();
        persistRememberedIdentifier(identifier);
        if (authTab === "signin" && !identifier.includes("@")) {
          const { token } = await api.login(identifier || "SOM-SCAN", password);
          auth.setToken(token);
          window.location.replace("/function/tasks");
          return;
        }
        const res =
          authTab === "signup"
            ? await firebaseSignUp(identifier, password, displayName.trim())
            : await firebaseSignIn(identifier, password);
        auth.setToken(res.idToken);
        await platformApi.syncAuth().catch(() => {});
        if (authTab === "signup") {
          setNotice("Account created and verification email sent.");
        }
        window.location.replace("/function/tasks");
        return;
      }
      if (authTab === "reset") {
        setNotice("Local account passwords are managed by your workspace administrator or via CLI setup.");
        setAuthTab("signin");
        return;
      }
      const userId = username.trim() || "SOM-SCAN";
      persistRememberedIdentifier(userId);
      const { token } = await api.login(userId, password);
      auth.setToken(token);
      window.location.replace("/function/tasks");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("Incorrect username or password"));
    } finally {
      setLoading(false);
    }
  }

  function handleForgotPassword() {
    setError("");
    if (firebaseEnabled) {
      setNotice("");
      setAuthTab("reset");
      return;
    }
    setNotice("Local workspace passwords can be reset by your SOM-SCAN admin in Admin Console -> Users.");
  }

  const slide = HERO_SLIDES[activeSlide] ?? HERO_SLIDES[0];

  if (checking) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-gradient-to-br from-[#EAEBFF] via-[#F7F5FD] to-[#FBF1EC]">
        <div className="flex items-center gap-2.5 rounded-full bg-white/90 px-5 py-2.5 text-sm font-medium text-slate-600 shadow-sm">
          <Loader2 className="size-4 animate-spin text-indigo-600" />
          <span>Initializing SOM-SCAN...</span>
        </div>
      </div>
    );
  }

  const isLocalSignupNotice = !firebaseEnabled && authTab === "signup";
  const isSubmitDisabled =
    loading ||
    isLocalSignupNotice ||
    (firebaseEnabled
      ? !email || (authTab !== "reset" && (!password || !agreed))
      : authTab !== "reset" && (!password || !agreed));

  return (
    <div
      className="relative flex min-h-screen w-full items-center justify-center overflow-hidden p-4 sm:p-8"
      style={{
        background:
          "linear-gradient(128deg, #E7E8FD 0%, #F4F2FC 45%, #FBF3F7 78%, #FDF3EA 100%)",
      }}
    >
      {/* Subtle diagonal ambient light ribbons matching the clean pastel canvas */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-36 -left-32 h-[520px] w-[760px] -rotate-12 rounded-full bg-white/35 blur-3xl"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -right-24 -bottom-32 h-[480px] w-[680px] -rotate-12 rounded-full bg-[#FDECE4]/70 blur-3xl"
      />

      {/* Main split card container */}
      <div className="relative z-10 grid w-full max-w-[1040px] overflow-hidden rounded-[28px] bg-white p-3 shadow-[0_24px_70px_-15px_rgba(30,41,82,0.14)] sm:p-4 lg:min-h-[640px] lg:grid-cols-[1fr_1.06fr] lg:gap-4 lg:p-5">
        {/* Left column: Authentication Form */}
        <div className="flex flex-col justify-between px-4 py-6 sm:px-8 lg:px-10 lg:py-8">
          <div className="mx-auto w-full max-w-[360px] flex-1 flex flex-col justify-center">
            {/* Brand Header */}
            <div className="flex flex-col items-center text-center">
              <Link href="/" className="group inline-flex items-center gap-2 focus:outline-none">
                <img
                  src="/somscan-logo.svg"
                  alt="SOM-SCAN"
                  className="size-8 rounded-lg transition-transform group-hover:scale-105"
                />
                <span className="bg-gradient-to-r from-[#2563EB] via-[#5B4CE6] to-[#9333EA] bg-clip-text text-xl font-extrabold tracking-tight text-transparent">
                  SOM-SCAN
                </span>
              </Link>

              <h1 className="mt-4 text-[26px] font-bold tracking-tight text-[#141827]">
                {authTab === "reset"
                  ? "Reset Password"
                  : authTab === "signup"
                    ? "Create Your Account"
                    : "Welcome to SOM-SCAN"}
              </h1>
            </div>

            {/* Segmented Sign In / Sign Up pill switcher */}
            {authTab !== "reset" ? (
              <div className="mt-6 grid grid-cols-2 rounded-xl border border-slate-200/80 bg-[#F8F9FC] p-1">
                <button
                  type="button"
                  onClick={() => {
                    setAuthTab("signin");
                    setError("");
                    setNotice("");
                  }}
                  className={`rounded-lg py-2 text-xs font-semibold transition-all ${
                    authTab === "signin"
                      ? "bg-white text-[#141827] shadow-[0_1px_4px_rgba(15,23,42,0.08)]"
                      : "text-slate-400 hover:text-slate-700"
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthTab("signup");
                    setError("");
                    setNotice("");
                  }}
                  className={`rounded-lg py-2 text-xs font-semibold transition-all ${
                    authTab === "signup"
                      ? "bg-white text-[#141827] shadow-[0_1px_4px_rgba(15,23,42,0.08)]"
                      : "text-slate-400 hover:text-slate-700"
                  }`}
                >
                  Sign Up
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setAuthTab("signin");
                  setError("");
                  setNotice("");
                }}
                className="mt-4 inline-flex items-center justify-center gap-1.5 text-xs font-medium text-indigo-600 hover:text-indigo-700"
              >
                <ArrowLeft className="size-3.5" />
                Back to Sign In
              </button>
            )}

            {/* Form */}
            <form onSubmit={handleSubmit} className="mt-6 space-y-4">
              {isLocalSignupNotice ? (
                <div className="rounded-xl border border-indigo-100 bg-indigo-50/70 p-4 text-left text-xs leading-relaxed text-slate-700">
                  <p className="font-semibold text-indigo-950">Self-Hosted Workspace Provisioning</p>
                  <p className="mt-1 text-slate-600">
                    New local operator accounts are provisioned by your SOM-SCAN administrator in Admin Console, or during initial workspace setup.
                  </p>
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setAuthTab("signin")}
                      className="rounded-full bg-[#141827] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#1f253c]"
                    >
                      Sign In with Operator ID
                    </button>
                    <Link
                      href="/setup"
                      className="rounded-full border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      First-Time Setup
                    </Link>
                  </div>
                </div>
              ) : (
                <>
                  {firebaseEnabled && authTab === "signup" && (
                    <div className="space-y-1.5">
                      <Label htmlFor="displayName" className="text-xs font-medium text-slate-700">
                        Operator Name
                      </Label>
                      <Input
                        id="displayName"
                        type="text"
                        placeholder="e.g. Alex Carter"
                        value={displayName}
                        onChange={(e) => setDisplayName(e.target.value)}
                        className="h-11 rounded-xl border-slate-200 bg-white px-3.5 text-sm text-slate-900 placeholder:text-slate-400 focus-visible:border-indigo-500 focus-visible:ring-indigo-500/20"
                      />
                    </div>
                  )}

                  {firebaseEnabled ? (
                    <div className="space-y-1.5">
                      <Label htmlFor="email" className="text-xs font-medium text-slate-700">
                        {authTab === "signin" ? "Email or Operator ID" : "Work Email"}
                      </Label>
                      <Input
                        id="email"
                        type={authTab === "signin" ? "text" : "email"}
                        placeholder={authTab === "signin" ? "operator@somscan.io or username" : "operator@company.com"}
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        autoFocus
                        className="h-11 rounded-xl border-slate-200 bg-white px-3.5 text-sm text-slate-900 placeholder:text-slate-400 focus-visible:border-indigo-500 focus-visible:ring-indigo-500/20"
                      />
                    </div>
                  ) : (
                    <div className="space-y-1.5">
                      <Label htmlFor="username" className="text-xs font-medium text-slate-700">
                        Email or Username
                      </Label>
                      <Input
                        id="username"
                        type="text"
                        placeholder="SOM-SCAN"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        className="h-11 rounded-xl border-slate-200 bg-white px-3.5 text-sm text-slate-900 placeholder:text-slate-400 focus-visible:border-indigo-500 focus-visible:ring-indigo-500/20"
                      />
                    </div>
                  )}

                  {authTab !== "reset" && (
                    <div className="space-y-1.5">
                      <Label htmlFor="password" className="text-xs font-medium text-slate-700">
                        Password
                      </Label>
                      <div className="relative">
                        <Input
                          id="password"
                          type={showPassword ? "text" : "password"}
                          placeholder="Password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          autoFocus={!firebaseEnabled}
                          className="h-11 rounded-xl border-slate-200 bg-white pr-10 pl-3.5 text-sm text-slate-900 placeholder:text-slate-400 focus-visible:border-indigo-500 focus-visible:ring-indigo-500/20"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((prev) => !prev)}
                          aria-label={showPassword ? "Hide password" : "Show password"}
                          className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 transition-colors hover:text-slate-600"
                        >
                          {showPassword ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                        </button>
                      </div>
                    </div>
                  )}

                  {/* Remember me + Forgot your password row matching reference */}
                  {authTab !== "reset" && (
                    <div className="flex items-center justify-between pt-0.5">
                      <div className="flex items-center gap-2">
                        <Switch
                          id="remember-me"
                          size="sm"
                          checked={rememberMe}
                          onCheckedChange={setRememberMe}
                          className="data-checked:bg-[#5B4CE6] data-unchecked:bg-slate-200"
                        />
                        <label
                          htmlFor="remember-me"
                          className="cursor-pointer select-none text-xs font-medium text-slate-600"
                        >
                          Remember me
                        </label>
                      </div>
                      <button
                        type="button"
                        onClick={handleForgotPassword}
                        className="text-xs font-medium text-[#6C47FF] hover:text-[#5533E6] hover:underline"
                      >
                        Forgot your password?
                      </button>
                    </div>
                  )}

                  {/* Terms of Use Agreement */}
                  {authTab !== "reset" && (
                    <div className="flex items-center gap-2 pt-0.5">
                      <Checkbox
                        id="agree-terms"
                        checked={agreed}
                        onCheckedChange={(v) => setAgreed(Boolean(v))}
                        className="border-slate-300 data-[state=checked]:border-[#5B4CE6] data-[state=checked]:bg-[#5B4CE6]"
                      />
                      <label
                        htmlFor="agree-terms"
                        className="cursor-pointer select-none text-xs text-slate-500"
                      >
                        I have read and agree to{" "}
                        <button
                          type="button"
                          onClick={(e) => {
                            e.preventDefault();
                            setTermsOpen(true);
                          }}
                          className="font-medium text-[#6C47FF] hover:underline"
                        >
                          {t("Terms of Use")}
                        </button>
                      </label>
                    </div>
                  )}

                  {notice && (
                    <p className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-700">
                      {notice}
                    </p>
                  )}
                  {error && (
                    <p className="rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-600">
                      {error}
                    </p>
                  )}

                  <Button
                    type="submit"
                    disabled={isSubmitDisabled}
                    className="mt-1 h-11 w-full rounded-full bg-[#151828] text-sm font-semibold text-white shadow-sm transition-all hover:bg-[#232842] disabled:bg-[#151828]/50"
                  >
                    {loading ? (
                      <span className="inline-flex items-center gap-2">
                        <Loader2 className="size-4 animate-spin" />
                        <span>{t("Signing in...")}</span>
                      </span>
                    ) : authTab === "signup" ? (
                      "Create account"
                    ) : authTab === "reset" ? (
                      "Send reset email"
                    ) : (
                      "Log in"
                    )}
                  </Button>
                </>
              )}
            </form>

            {/* Divider + Secondary Action */}
            <div className="mt-5">
              <div className="relative flex items-center justify-center py-1">
                <div className="h-px w-full bg-slate-200/80" />
                <span className="bg-white px-3 text-[11px] font-medium text-slate-400">or</span>
              </div>

              <Link
                href="/"
                className="mt-3 flex h-11 w-full items-center justify-center gap-2.5 rounded-xl border border-slate-200 bg-white px-4 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-50"
              >
                <Shield className="size-4 text-[#5B4CE6]" />
                <span>Explore SOM-SCAN Overview</span>
              </Link>
            </div>
          </div>
        </div>

        {/* Right column: Soft Lavender Hero Panel + Team Illustration */}
        <div
          className="relative hidden flex-col justify-between overflow-hidden rounded-[22px] pt-10 lg:flex"
          style={{
            background:
              "linear-gradient(155deg, #ECEEFF 0%, #EFEAFF 52%, #E5DAFE 100%)",
          }}
        >
          {/* Decorative top copy */}
          <div className="relative z-10 px-8 text-center xl:px-10">
            <h2 className="text-[28px] leading-tight font-bold tracking-tight text-[#111827]">
              {slide.title}
            </h2>
            <p className="mx-auto mt-3 max-w-[380px] text-[13px] leading-relaxed text-slate-600">
              {slide.description}
            </p>
            <p className="mt-4 inline-flex items-center justify-center gap-1.5 text-xs font-semibold italic text-slate-800">
              <Sparkles className="size-3.5 text-amber-500" />
              <span>{slide.tagline}</span>
              <Sparkles className="size-3.5 text-amber-500" />
            </p>

            {/* 3-bar Carousel Indicator */}
            <div className="mt-4 flex items-center justify-center gap-1.5" role="tablist" aria-label="Platform highlights">
              {HERO_SLIDES.map((s, idx) => (
                <button
                  key={s.title}
                  type="button"
                  role="tab"
                  aria-selected={idx === activeSlide}
                  aria-label={s.title}
                  onClick={() => setActiveSlide(idx)}
                  className={`h-1.5 rounded-full transition-all duration-300 ${
                    idx === activeSlide
                      ? "w-6 bg-[#5B4CE6]"
                      : "w-3.5 bg-white/85 hover:bg-white"
                  }`}
                />
              ))}
            </div>
          </div>

          {/* Flat editorial illustration anchored to the bottom of the rounded panel */}
          <div className="relative mt-4 flex w-full items-end justify-center overflow-hidden">
            <img
              src="/images/login-hero.jpg"
              alt="SOM-SCAN SecOps security engineering team collaborating"
              className="w-full max-w-[520px] select-none object-cover object-bottom mix-blend-multiply"
              style={{
                maskImage: "linear-gradient(to bottom, transparent 0%, black 14%, black 100%)",
                WebkitMaskImage: "linear-gradient(to bottom, transparent 0%, black 14%, black 100%)",
              }}
            />
          </div>
        </div>
      </div>

      {/* Preserved Terms of Use & Disclaimer Modal */}
      <Dialog open={termsOpen} onOpenChange={setTermsOpen}>
        <DialogContent className="gap-0 p-0 sm:max-w-2xl">
          <DialogHeader className="flex-row items-center gap-3 border-b px-6 py-4">
            <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <ShieldCheck className="size-5" />
            </div>
            <div className="space-y-0.5">
              <DialogTitle className="text-base">{t("SOM-SCAN Terms of Use and Disclaimer")}</DialogTitle>
              <p className="text-xs text-muted-foreground">
                {t("Version v1.1 · Effective 2026-10-11 · Please read all the following terms in full before signing in")}
              </p>
            </div>
          </DialogHeader>

          <div
            ref={termsBodyRef}
            onScroll={handleTermsScroll}
            className="max-h-[60vh] space-y-5 overflow-y-auto px-6 py-5 text-sm leading-relaxed text-muted-foreground"
          >
            <p className="rounded-lg border bg-muted/40 p-3 text-foreground/80">
              {t(
                'This Terms of Use and Disclaimer (the "Statement") is the agreement between you and the SOM-SCAN project authors and contributors regarding your use of this software. Please read it carefully and fully understand each provision before use, especially the disclaimer, liability-limitation, and prohibition clauses highlighted in bold or color blocks.',
              )}
              <span className="font-medium text-foreground">
                {" "}
                {t(
                  "Once you download, install, access, or use this software in any way, you are deemed to have read, understood, and agreed to be bound by all of this Statement.",
                )}
              </span>
            </p>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  1
                </span>
                {t("Article 1 · Definitions and Open-Source License")}
              </h4>
              <p className="pl-7">
                {t(
                  "This software (SOM-SCAN) is an open-source program released under the GNU Affero General Public License v3.0 (AGPL-3.0). You may freely use, copy, modify, and distribute it under that license; however, any derivative work (including online services provided to third parties over a network) must likewise be open-sourced under the AGPL-3.0 license with the complete corresponding source code made public to its users. The full AGPL-3.0 terms are governed by the accompanying LICENSE file.",
                )}
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  2
                </span>
                {t("Article 2 · Permitted Scope of Use")}
              </h4>
              <p className="pl-7">
                {t(
                  "This software is a security-testing platform. You may use it for: personal study, code research, and technical verification in environments you set up yourself; security testing of systems you own; security testing of third-party systems when you hold the owner's explicit authorization; and testing within the written scope of a bug bounty or vulnerability disclosure program, in compliance with that program's rules of engagement. You are responsible for obtaining and keeping proof of authorization, for staying inside the authorized scope, and for the safety and proportionality of every action the software takes on your behalf.",
                )}
              </p>
            </section>

            <section className="space-y-2">
              <h4 className="flex items-center gap-2 font-medium text-destructive">
                <span className="flex size-5 items-center justify-center rounded-md bg-destructive/10 text-xs font-semibold text-destructive">
                  3
                </span>
                <AlertTriangle className="size-4" />
                {t("Article 3 · Prohibited Conduct")}
              </h4>
              <ul className="ml-7 list-decimal space-y-1.5 rounded-lg border border-destructive/20 bg-destructive/5 p-3 pl-8 text-foreground/80 marker:text-destructive/70">
                <li>
                  {t(
                    "Strictly forbidden: scanning, probing, exploiting, or attacking any system whose owner has not explicitly authorized you to test it, or exceeding the authorized scope or a program's rules of engagement once granted;",
                  )}
                </li>
                <li>
                  {t(
                    "Strictly forbidden: using this software for illegal intrusion, data theft, extortion, denial of service (DoS/DDoS), or any destructive or criminal activity;",
                  )}
                </li>
                <li>
                  {t(
                    "Strictly forbidden: removing, tampering with, or circumventing any copyright, license, or security notice in this software or its output;",
                  )}
                </li>
                <li>
                  {t(
                    "Strictly forbidden: engaging in any conduct that violates the laws, regulations, or regulatory rules of your country or region.",
                  )}
                </li>
              </ul>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  4
                </span>
                {t("Article 4 · Intellectual Property")}
              </h4>
              <p className="pl-7">
                {t(
                  "The copyright and related intellectual property of this software belong to the project authors and contributors, who grant you the corresponding rights within the scope of the AGPL-3.0 license. Beyond the rights expressly granted by that license, this Statement grants you no other rights, expressly or by implication.",
                )}
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  5
                </span>
                {t("Article 5 · Data and Privacy")}
              </h4>
              <p className="pl-7">
                {t(
                  "This software is a self-deployable open-source program; the authors run no centralized service and neither collect nor upload your usage data. All data you generate, process, or touch while using it stays under your control, and you are responsible for its legality and security; any consequence of improper data handling is yours to bear.",
                )}
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  6
                </span>
                {t("Article 6 · Compliance and Legal Liability")}
              </h4>
              <p className="pl-7">
                {t(
                  "You must comply on your own with all laws and regulations of your country or region on cybersecurity, data security and personal-information protection, computer crime, and the like (for example, laws on unauthorized access to computer systems, on personal-data protection, and on the responsibilities of security researchers and penetration testers in your jurisdiction).",
                )}
                <span className="font-medium text-foreground">
                  {" "}
                  {t(
                    "All legal liability and consequences arising from your violation of the above laws and regulations or of this Statement are borne by you alone and have nothing to do with this software's authors and contributors.",
                  )}
                </span>
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  7
                </span>
                {t("Article 7 · Disclaimer and Limitation of Liability")}
              </h4>
              <p className="pl-7">
                {t(
                  'This software is provided on an "AS IS" and "AS AVAILABLE" basis, without any express or implied warranty, including but not limited to warranties of merchantability, fitness for a particular purpose, accuracy, and non-infringement. To the maximum extent permitted by applicable law, this software\'s authors and contributors are not liable for any direct, indirect, incidental, special, or consequential loss arising from using or being unable to use this software (regardless of whether it is used properly), including but not limited to data loss, system damage, business interruption, loss of profit, or legal disputes.',
                )}
              </p>
            </section>

            <section className="space-y-1.5">
              <h4 className="flex items-center gap-2 font-medium text-foreground">
                <span className="flex size-5 items-center justify-center rounded-md bg-muted text-xs font-semibold text-muted-foreground">
                  8
                </span>
                {t("Article 8 · Changes to the Terms and Final Interpretation")}
              </h4>
              <p className="pl-7">
                {t(
                  "The authors may update this Statement from time to time as laws, regulations, or project development require; the updated version ships with the project and takes effect on its publication date, and your continued use of this software means you accept the revised terms. To the extent permitted by law, the authors hold the final right of interpretation of this Statement. If any provision of this Statement is held invalid, the remaining provisions stay in effect.",
                )}
              </p>
            </section>
          </div>

          <DialogFooter className="mx-0 mb-0 flex-col items-stretch gap-2 rounded-b-xl px-6 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-xs text-muted-foreground">
              {readToEnd ? t("You have read all the terms") : t("Scroll the terms to the bottom to confirm")}
            </p>
            <DialogClose asChild>
              <Button
                type="button"
                disabled={!readToEnd}
                onClick={() => {
                  setAgreed(true);
                  setError("");
                }}
              >
                {t("I have read and agree to all the terms")}
              </Button>
            </DialogClose>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
