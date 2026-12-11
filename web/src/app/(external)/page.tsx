"use client";

import { useEffect, useState } from "react";
import Link from "next/link";

import {
  Activity,
  ArrowRight,
  Bot,
  CheckCircle2,
  Coins,
  Database,
  Globe,
  Layers,
  Lock,
  Radar,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  Wrench,
} from "lucide-react";

import { auth } from "@/lib/auth";

const CAPABILITIES = [
  {
    icon: Bot,
    title: "Autonomous Multi-Agent Planner",
    description:
      "Coordinator, planner, exploration, and verification agents collaborate concurrently to discover and prove exploitable risks.",
    accent: "from-indigo-500/15 to-violet-500/10 text-[#5B4CE6]",
  },
  {
    icon: Wrench,
    title: "45+ Integrated Red-Team Toolkits",
    description:
      "Ships ready for nmap, nuclei, feroxbuster, sqlmap, metasploit, gdb, and playwright with self-healing Toolkiter installs.",
    accent: "from-blue-500/15 to-cyan-500/10 text-blue-600",
  },
  {
    icon: ShieldCheck,
    title: "Scoped Guardrails & Interception",
    description:
      "Enforce strict domain allowlists, balanced target noise pacing, and manual operator approval gates on sensitive actions.",
    accent: "from-emerald-500/15 to-teal-500/10 text-emerald-600",
  },
  {
    icon: Activity,
    title: "Live Execution & Traffic Telemetry",
    description:
      "Stream tool stdout, HTTP requests, LLM reasoning, and exploration graphs in real time without blind spots.",
    accent: "from-violet-500/15 to-purple-500/10 text-purple-600",
  },
  {
    icon: Database,
    title: "Isolated Per-Account Workspaces",
    description:
      "Every operator account runs on its own isolated workspace database so targets, tasks, and findings never leak across teams.",
    accent: "from-amber-500/15 to-orange-500/10 text-amber-600",
  },
  {
    icon: Coins,
    title: "Exact Token & Credit Accounting",
    description:
      "Real-time per-call token billing, active task reservations, and automatic balance guards protect your upstream API spend.",
    accent: "from-rose-500/15 to-pink-500/10 text-rose-600",
  },
] as const;

const TOOLKIT_CATEGORIES = [
  {
    id: "recon",
    label: "Recon & Discovery",
    tools: [
      { name: "nmap", role: "Port & service fingerprinting" },
      { name: "subfinder", role: "Passive subdomain enumeration" },
      { name: "httpx", role: "HTTP probe & tech detection" },
      { name: "naabu", role: "High-speed port scanner" },
      { name: "katana", role: "Next-gen endpoint crawler" },
      { name: "dnsx", role: "DNS resolution & brute-force" },
    ],
  },
  {
    id: "web",
    label: "Web & API Testing",
    tools: [
      { name: "nuclei", role: "Template CVE & misconfig scan" },
      { name: "feroxbuster", role: "Recursive content discovery" },
      { name: "ffuf", role: "Fast web & API fuzzing" },
      { name: "sqlmap", role: "Automated SQLi verification" },
      { name: "dalfox", role: "XSS parameter analysis" },
      { name: "nikto", role: "Web server hardening checks" },
    ],
  },
  {
    id: "binary",
    label: "Exploitation & Binary",
    tools: [
      { name: "metasploit", role: "Exploit framework & validation" },
      { name: "gdb", role: "Runtime binary debugging" },
      { name: "radare2", role: "Static & reverse engineering" },
      { name: "hydra", role: "Authorized credential testing" },
      { name: "john", role: "Hash auditing & strength check" },
      { name: "trufflehog", role: "Secret & leaked token detection" },
    ],
  },
  {
    id: "browser",
    label: "Browser & Runtime",
    tools: [
      { name: "playwright", role: "Headless DOM & SPA verification" },
      { name: "curl", role: "Raw HTTP payload inspection" },
      { name: "mitm-proxy", role: "Intercepted request replay" },
      { name: "gowitness", role: "Visual surface screenshots" },
      { name: "wpscan", role: "CMS security assessment" },
      { name: "gobuster", role: "Directory & vhost brute-force" },
    ],
  },
] as const;

const WORKFLOW_STEPS = [
  {
    step: "01",
    title: "Register Scope & Target Noise",
    description:
      "Add company domains, authorized endpoints, and select stealth, balanced, or thorough pacing before launch.",
  },
  {
    step: "02",
    title: "Deploy Autonomous SecOps Agents",
    description:
      "Watch planner and worker agents enumerate attack surfaces, execute verified toolkits, and adapt in real time.",
  },
  {
    step: "03",
    title: "Validate PoCs & Export Audit Reports",
    description:
      "Review evidence-backed findings, run one-click retests after fixes, and share executive-ready security reports.",
  },
] as const;

export default function LandingPage() {
  const [signedIn, setSignedIn] = useState(false);
  const [activeCategory, setActiveCategory] = useState<(typeof TOOLKIT_CATEGORIES)[number]["id"]>("recon");

  useEffect(() => {
    setSignedIn(Boolean(auth.getToken()));
  }, []);

  const currentTools =
    TOOLKIT_CATEGORIES.find((cat) => cat.id === activeCategory)?.tools ?? TOOLKIT_CATEGORIES[0].tools;

  return (
    <div className="min-h-screen bg-white text-[#141827] selection:bg-indigo-100 selection:text-indigo-900">
      {/* Sticky Top Navbar */}
      <header className="sticky top-0 z-40 border-b border-slate-200/70 bg-white/85 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <Link href="/" className="flex items-center gap-2.5">
            <img src="/somscan-logo.svg" alt="SOM-SCAN" className="size-8 rounded-lg" />
            <span className="bg-gradient-to-r from-[#2563EB] via-[#5B4CE6] to-[#9333EA] bg-clip-text text-lg font-extrabold tracking-tight text-transparent">
              SOM-SCAN
            </span>
            <span className="hidden rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-semibold tracking-wider text-indigo-700 sm:inline-flex">
              SECOPS
            </span>
          </Link>

          <nav className="hidden items-center gap-7 text-sm font-medium text-slate-600 md:flex">
            <a href="#capabilities" className="transition-colors hover:text-[#141827]">
              Capabilities
            </a>
            <a href="#toolchain" className="transition-colors hover:text-[#141827]">
              Toolchain
            </a>
            <a href="#workflow" className="transition-colors hover:text-[#141827]">
              Workflow
            </a>
            <a href="#security" className="transition-colors hover:text-[#141827]">
              Security
            </a>
          </nav>

          <div className="flex items-center gap-2.5">
            {signedIn ? (
              <>
                <Link
                  href="/dashboard"
                  className="hidden rounded-full border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-50 sm:inline-flex"
                >
                  Dashboard
                </Link>
                <Link
                  href="/function/tasks"
                  className="inline-flex items-center gap-1.5 rounded-full bg-[#151828] px-4 py-2 text-xs font-semibold text-white shadow-sm transition-all hover:bg-[#232842]"
                >
                  <span>Open Console</span>
                  <ArrowRight className="size-3.5" />
                </Link>
              </>
            ) : (
              <>
                <Link
                  href="/login"
                  className="rounded-full px-4 py-2 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-100"
                >
                  Sign In
                </Link>
                <Link
                  href="/login"
                  className="inline-flex items-center gap-1.5 rounded-full bg-[#151828] px-4 py-2 text-xs font-semibold text-white shadow-sm transition-all hover:bg-[#232842]"
                >
                  <span>Launch SOM-SCAN</span>
                  <ArrowRight className="size-3.5" />
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section with matching pastel gradient */}
      <section
        className="relative overflow-hidden pt-16 pb-20 sm:pt-20 sm:pb-24"
        style={{
          background:
            "linear-gradient(135deg, #E9EBFE 0%, #F5F3FC 48%, #FDF3EC 100%)",
        }}
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-24 left-1/4 h-[420px] w-[620px] rounded-full bg-white/45 blur-3xl"
        />
        <div className="relative mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-3xl text-center">
            <div className="inline-flex items-center gap-2 rounded-full border border-indigo-200/80 bg-white/90 px-3.5 py-1 text-xs font-semibold text-[#5B4CE6] shadow-xs">
              <Sparkles className="size-3.5 text-amber-500" />
              <span>Autonomous AI Penetration Testing & SecOps Platform</span>
            </div>

            <h1 className="mt-6 text-4xl leading-[1.12] font-extrabold tracking-tight text-[#141827] sm:text-5xl lg:text-[56px]">
              Autonomous Offense.{" "}
              <span className="bg-gradient-to-r from-[#2563EB] via-[#5B4CE6] to-[#9333EA] bg-clip-text text-transparent">
                Verified Defense.
              </span>
            </h1>

            <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-slate-600 sm:text-lg">
              SOM-SCAN orchestrates AI security agents across 45+ red-team toolkits to uncover, validate, and report
              real-world vulnerabilities — inside strict scope guardrails and isolated operator workspaces.
            </p>

            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <Link
                href={signedIn ? "/function/tasks" : "/login"}
                className="inline-flex h-12 items-center gap-2 rounded-full bg-[#151828] px-7 text-sm font-semibold text-white shadow-md transition-all hover:-translate-y-0.5 hover:bg-[#232842]"
              >
                <span>{signedIn ? "Open Tasks Console" : "Start Free Assessment"}</span>
                <ArrowRight className="size-4" />
              </Link>
              <a
                href="#capabilities"
                className="inline-flex h-12 items-center gap-2 rounded-full border border-slate-200/90 bg-white px-7 text-sm font-semibold text-slate-700 shadow-xs transition-colors hover:bg-slate-50"
              >
                Explore Capabilities
              </a>
            </div>

            <div className="mt-7 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-xs font-medium text-slate-500">
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="size-3.5 text-[#5B4CE6]" />
                45+ Red-Team Toolkits
              </span>
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="size-3.5 text-[#5B4CE6]" />
                Per-User Isolated DB
              </span>
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2 className="size-3.5 text-[#5B4CE6]" />
                AGPL-3.0 Open Source
              </span>
            </div>
          </div>

          {/* Console Mockup Preview Card */}
          <div className="mx-auto mt-14 max-w-5xl rounded-[26px] border border-white/90 bg-white/95 p-3 shadow-[0_32px_90px_-20px_rgba(30,41,82,0.18)] sm:p-4">
            {/* Browser Bar */}
            <div className="flex items-center justify-between border-b border-slate-100 px-3 pb-3">
              <div className="flex items-center gap-1.5">
                <span className="size-2.5 rounded-full bg-rose-400/80" />
                <span className="size-2.5 rounded-full bg-amber-400/80" />
                <span className="size-2.5 rounded-full bg-emerald-400/80" />
              </div>
              <div className="rounded-full bg-slate-100 px-4 py-1 text-[11px] font-medium text-slate-500">
                somscan.app/function/tasks
              </div>
              <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700">
                <span className="size-1.5 animate-pulse rounded-full bg-emerald-500" />
                Live Telemetry
              </span>
            </div>

            {/* Inner Workspace Preview */}
            <div className="mt-3 grid gap-4 lg:grid-cols-[210px_1fr]">
              {/* Mini Sidebar Preview */}
              <div className="hidden rounded-2xl border border-slate-100 bg-[#F8F9FC] p-3.5 lg:flex lg:flex-col lg:justify-between">
                <div className="space-y-1.5">
                  <div className="mb-3 flex items-center gap-2 px-2">
                    <img src="/somscan-logo.svg" alt="SOM-SCAN" className="size-5 rounded" />
                    <span className="text-xs font-bold text-[#141827]">SOM-SCAN</span>
                  </div>
                  {[
                    { label: "Dashboard", active: false, icon: Layers },
                    { label: "Tasks", active: true, icon: Radar },
                    { label: "Findings", active: false, icon: ShieldCheck },
                    { label: "Toolkit Studio", active: false, icon: Wrench },
                    { label: "HTTP Traffic", active: false, icon: Globe },
                    { label: "Billing & Usage", active: false, icon: Coins },
                  ].map((item) => {
                    const Icon = item.icon;
                    return (
                      <div
                        key={item.label}
                        className={`flex items-center gap-2.5 rounded-xl px-3 py-2 text-xs font-medium ${
                          item.active
                            ? "bg-white text-[#5B4CE6] shadow-xs"
                            : "text-slate-500"
                        }`}
                      >
                        <Icon className="size-3.5" />
                        <span>{item.label}</span>
                      </div>
                    );
                  })}
                </div>

                <div className="rounded-xl border border-indigo-100 bg-indigo-50/70 p-2.5 text-[11px] text-indigo-950">
                  <p className="font-semibold">Toolkiter Agent</p>
                  <p className="mt-0.5 text-slate-600">Auto-installs missing CLI tools cleanly.</p>
                </div>
              </div>

              {/* Main Console Preview */}
              <div className="space-y-4 rounded-2xl border border-slate-100 bg-[#FCFDFE] p-4 sm:p-5">
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-xl border border-slate-100 bg-white p-3">
                    <p className="text-[11px] font-medium text-slate-400">Active Agents</p>
                    <p className="mt-1 text-xl font-bold text-[#141827]">4 Running</p>
                  </div>
                  <div className="rounded-xl border border-slate-100 bg-white p-3">
                    <p className="text-[11px] font-medium text-slate-400">Toolkit Matrix</p>
                    <p className="mt-1 text-xl font-bold text-[#5B4CE6]">45 Ready</p>
                  </div>
                  <div className="rounded-xl border border-slate-100 bg-white p-3">
                    <p className="text-[11px] font-medium text-slate-400">Verified PoCs</p>
                    <p className="mt-1 text-xl font-bold text-emerald-600">12 Closed</p>
                  </div>
                  <div className="rounded-xl border border-slate-100 bg-white p-3">
                    <p className="text-[11px] font-medium text-slate-400">Scan Profile</p>
                    <p className="mt-1 text-xl font-bold text-slate-800">Balanced</p>
                  </div>
                </div>

                {/* Live Terminal Stream Card */}
                <div className="overflow-hidden rounded-xl bg-[#141827] p-4 font-mono text-xs text-slate-200">
                  <div className="mb-2.5 flex items-center justify-between text-[11px] text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <Terminal className="size-3.5 text-indigo-400" />
                      planner-worker · assessment #14 · scoped
                    </span>
                    <span className="text-emerald-400">Token Optimizer ON</span>
                  </div>
                  <div className="space-y-1.5 leading-relaxed">
                    <p>
                      <span className="text-indigo-400">[recon]</span> subfinder + httpx enumerated 14 live HTTPS
                      endpoints inside authorized scope
                    </p>
                    <p>
                      <span className="text-amber-400">[nuclei]</span> verified exposed staging header &amp; CORS
                      misconfiguration on api.target.tld
                    </p>
                    <p>
                      <span className="text-emerald-400">[report]</span> PoC validated via Playwright · added to
                      isolated workspace ledger
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Capabilities Grid */}
      <section id="capabilities" className="mx-auto max-w-7xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-2xl text-center">
          <p className="text-xs font-bold tracking-widest text-[#5B4CE6] uppercase">Platform Capabilities</p>
          <h2 className="mt-2.5 text-3xl font-bold tracking-tight text-[#141827] sm:text-4xl">
            Everything a Modern SecOps Team Needs
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-slate-600 sm:text-base">
            Designed to pair autonomous AI reasoning with real offensive security tooling, strict isolation, and full
            auditability.
          </p>
        </div>

        <div className="mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          {CAPABILITIES.map((cap) => {
            const Icon = cap.icon;
            return (
              <div
                key={cap.title}
                className="group rounded-2xl border border-slate-200/80 bg-white p-6 transition-all hover:-translate-y-0.5 hover:border-indigo-200 hover:shadow-[0_16px_40px_-15px_rgba(91,76,230,0.16)]"
              >
                <div
                  className={`inline-flex size-11 items-center justify-center rounded-xl bg-gradient-to-br ${cap.accent}`}
                >
                  <Icon className="size-5" />
                </div>
                <h3 className="mt-4 text-base font-bold text-[#141827]">{cap.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-600">{cap.description}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* Interactive Toolchain Showcase */}
      <section id="toolchain" className="border-y border-slate-100 bg-[#F8F9FD] py-20">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="flex flex-col justify-between gap-6 lg:flex-row lg:items-end">
            <div className="max-w-xl">
              <p className="text-xs font-bold tracking-widest text-[#5B4CE6] uppercase">Unified Red-Team Arsenal</p>
              <h2 className="mt-2 text-3xl font-bold tracking-tight text-[#141827] sm:text-4xl">
                45+ Security Tools Ready on Demand
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-slate-600">
                Agents invoke industry-standard tools seamlessly — and when a binary is absent, the dedicated Toolkiter
                agent installs and verifies it automatically.
              </p>
            </div>

            <div className="flex flex-wrap gap-2">
              {TOOLKIT_CATEGORIES.map((cat) => (
                <button
                  key={cat.id}
                  type="button"
                  onClick={() => setActiveCategory(cat.id)}
                  className={`rounded-full px-4 py-2 text-xs font-semibold transition-all ${
                    activeCategory === cat.id
                      ? "bg-[#151828] text-white shadow-xs"
                      : "border border-slate-200 bg-white text-slate-600 hover:text-[#141827]"
                  }`}
                >
                  {cat.label}
                </button>
              ))}
            </div>
          </div>

          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {currentTools.map((tool) => (
              <div
                key={tool.name}
                className="flex items-center justify-between rounded-2xl border border-slate-200/80 bg-white px-5 py-4 shadow-2xs"
              >
                <div>
                  <p className="font-mono text-sm font-bold text-[#141827]">{tool.name}</p>
                  <p className="mt-0.5 text-xs text-slate-500">{tool.role}</p>
                </div>
                <span className="rounded-full bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-700">
                  Ready
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 3-Step Workflow + Security Split Showcase */}
      <section id="workflow" className="mx-auto max-w-7xl px-4 py-20 sm:px-6 lg:px-8">
        <div className="grid items-center gap-12 lg:grid-cols-[1.05fr_0.95fr]">
          <div>
            <p className="text-xs font-bold tracking-widest text-[#5B4CE6] uppercase">How It Works</p>
            <h2 className="mt-2 text-3xl font-bold tracking-tight text-[#141827] sm:text-4xl">
              From Target Scope to Verified Report in Three Steps
            </h2>

            <div className="mt-8 space-y-6">
              {WORKFLOW_STEPS.map((item) => (
                <div key={item.step} className="flex gap-4">
                  <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-indigo-50 font-mono text-xs font-bold text-[#5B4CE6]">
                    {item.step}
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-[#141827]">{item.title}</h3>
                    <p className="mt-1 text-sm leading-relaxed text-slate-600">{item.description}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div
            id="security"
            className="overflow-hidden rounded-[26px] border border-indigo-100 p-6 sm:p-8"
            style={{
              background: "linear-gradient(155deg, #ECEEFF 0%, #EFEAFF 55%, #E6DCFF 100%)",
            }}
          >
            <div className="flex items-center gap-2 text-xs font-bold text-[#5B4CE6]">
              <Lock className="size-4" />
              <span>Authorized &amp; Isolated by Design</span>
            </div>
            <h3 className="mt-3 text-2xl font-bold text-[#141827]">Built for Responsible Security Operations</h3>
            <p className="mt-2 text-sm leading-relaxed text-slate-600">
              Multi-tenant SQLite workspace isolation, operator role boundaries, scoped interception rules, and AGPL-3.0
              transparency keep every engagement accountable.
            </p>

            <div className="mt-6 overflow-hidden rounded-2xl bg-white/60">
              <img
                src="/images/login-hero.jpg"
                alt="SOM-SCAN SecOps collaboration"
                className="w-full object-cover mix-blend-multiply"
              />
            </div>
          </div>
        </div>
      </section>

      {/* Bottom CTA Banner */}
      <section className="mx-auto max-w-7xl px-4 pb-20 sm:px-6 lg:px-8">
        <div
          className="relative overflow-hidden rounded-[28px] px-6 py-14 text-center sm:px-12"
          style={{
            background: "linear-gradient(135deg, #ECEEFF 0%, #F4EEFF 52%, #FDF2EB 100%)",
          }}
        >
          <div className="mx-auto max-w-2xl">
            <h2 className="text-3xl font-bold tracking-tight text-[#141827] sm:text-4xl">
              Ready to Launch Your SecOps Workspace?
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-600 sm:text-base">
              Sign in to the SOM-SCAN console to start a scoped assessment, inspect live telemetry, or configure your
              red-team agent toolkit.
            </p>
            <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
              <Link
                href={signedIn ? "/function/tasks" : "/login"}
                className="inline-flex h-12 items-center gap-2 rounded-full bg-[#151828] px-8 text-sm font-semibold text-white shadow-md transition-all hover:bg-[#232842]"
              >
                <span>{signedIn ? "Go to Console" : "Sign In to SOM-SCAN"}</span>
                <ArrowRight className="size-4" />
              </Link>
              <Link
                href="/setup"
                className="inline-flex h-12 items-center gap-2 rounded-full border border-slate-200 bg-white px-7 text-sm font-semibold text-slate-700 transition-colors hover:bg-slate-50"
              >
                <Shield className="size-4 text-[#5B4CE6]" />
                <span>Self-Hosted Setup</span>
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* Clean Footer */}
      <footer className="border-t border-slate-100 bg-white py-10">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-4 px-4 text-xs text-slate-500 sm:flex-row sm:px-6 lg:px-8">
          <div className="flex items-center gap-2">
            <img src="/somscan-logo.svg" alt="SOM-SCAN" className="size-5 rounded" />
            <span className="font-bold text-[#141827]">SOM-SCAN</span>
            <span>· Autonomous Security Operations · AGPL-3.0 Open Source</span>
          </div>
          <div className="flex items-center gap-5 font-medium">
            <Link href="/login" className="hover:text-[#141827]">
              Sign In
            </Link>
            <Link href="/setup" className="hover:text-[#141827]">
              Setup
            </Link>
            <a href="#capabilities" className="hover:text-[#141827]">
              Capabilities
            </a>
            <a href="#toolchain" className="hover:text-[#141827]">
              Toolchain
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
