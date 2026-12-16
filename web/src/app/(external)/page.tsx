"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { Menu, X } from "lucide-react";

import { ThemeToggle } from "@/components/theme-toggle";
import { auth } from "@/lib/auth";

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

const NAV_LINKS = [
  { href: "#capabilities", label: "Capabilities" },
  { href: "#toolchain", label: "Toolchain" },
  { href: "#workflow", label: "Workflow" },
  { href: "#security", label: "Security" },
] as const;

const CAPABILITIES = [
  {
    title: "Multi-agent planning",
    description:
      "Coordinator, planner, exploration and verification agents work in parallel to find risks and prove they are exploitable.",
  },
  {
    title: "Security toolkit",
    description:
      "nmap, nuclei, feroxbuster, sqlmap, metasploit, gdb, Playwright and more. Missing tools are installed on demand.",
  },
  {
    title: "Scope control",
    description:
      "Domain allowlists, request pacing against the target, and operator approval before sensitive actions run.",
  },
  {
    title: "Live telemetry",
    description: "Follow tool output, HTTP requests, model reasoning and the exploration graph while a task runs.",
  },
  {
    title: "Per-account workspaces",
    description: "Targets, tasks and findings belong to the account that created them.",
  },
  {
    title: "Token and credit accounting",
    description: "Per-call token billing, reservations for active tasks and balance limits on API spend.",
  },
] as const;

const WORKFLOW_STEPS = [
  {
    title: "Define the scope",
    description: "Add company domains and authorized endpoints, then choose how much traffic the target should see.",
  },
  {
    title: "Run the assessment",
    description: "Planner and worker agents map the attack surface, run tools and adjust as they learn.",
  },
  {
    title: "Review and report",
    description: "Check the evidence behind each finding, retest after a fix and export the report.",
  },
] as const;

const SAMPLE_RUN = [
  { stage: "Scope", result: "*.target.tld, balanced profile" },
  { stage: "Recon", result: "14 live HTTPS endpoints (subfinder, httpx)" },
  { stage: "Scan", result: "CORS misconfiguration on api.target.tld" },
  { stage: "Verify", result: "Request replayed in Playwright" },
  { stage: "Report", result: "Finding confirmed, evidence saved" },
] as const;

const GUARDRAILS = [
  "Agents work only against the domains and endpoints you authorize.",
  "Sensitive actions can be held until an operator approves them.",
  "HTTP traffic is recorded, so a finding can be traced to its requests.",
  "The source is available under AGPL-3.0 and can be audited.",
] as const;

const PRIMARY_BUTTON =
  "inline-flex items-center justify-center rounded-md bg-blue-700 font-medium text-white transition-colors hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500";
const SECONDARY_BUTTON =
  "inline-flex items-center justify-center rounded-md border border-zinc-300 font-medium text-zinc-900 transition-colors hover:bg-zinc-100 dark:border-zinc-700 dark:text-zinc-100 dark:hover:bg-zinc-900";
const RULE = "border-zinc-200 dark:border-zinc-800";
const MUTED = "text-zinc-600 dark:text-zinc-400";
const HEADING = "text-2xl font-semibold tracking-tight text-balance sm:text-3xl";
const CONTAINER = "mx-auto max-w-6xl px-4 sm:px-6";

export default function LandingPage() {
  const [signedIn, setSignedIn] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [activeCategory, setActiveCategory] = useState<(typeof TOOLKIT_CATEGORIES)[number]["id"]>("recon");

  useEffect(() => {
    setSignedIn(Boolean(auth.getToken()));
  }, []);

  const currentTools =
    TOOLKIT_CATEGORIES.find((cat) => cat.id === activeCategory)?.tools ?? TOOLKIT_CATEGORIES[0].tools;
  const consoleHref = signedIn ? "/function/tasks" : "/login";

  return (
    <div className="min-h-screen bg-white text-zinc-900 dark:bg-zinc-950 dark:text-zinc-100">
      <header className={`sticky top-0 z-40 border-b bg-white dark:bg-zinc-950 ${RULE}`}>
        <div className={`${CONTAINER} flex h-14 items-center justify-between gap-3`}>
          <div className="flex items-center gap-8">
            <Link href="/" className="flex items-center gap-2">
              <img src="/somscan-logo.svg" alt="" className="size-6" />
              <span className="font-semibold tracking-tight">SOMSCAN</span>
            </Link>
            <nav className={`hidden items-center gap-6 text-sm md:flex ${MUTED}`}>
              {NAV_LINKS.map((link) => (
                <a key={link.href} href={link.href} className="hover:text-zinc-900 dark:hover:text-white">
                  {link.label}
                </a>
              ))}
            </nav>
          </div>

          <div className="flex items-center gap-3">
            <ThemeToggle />
            {!signedIn && (
              <Link href="/login" className={`hidden text-sm font-medium sm:inline ${MUTED}`}>
                Sign in
              </Link>
            )}
            <Link href={consoleHref} className={`${PRIMARY_BUTTON} h-8 px-3 text-sm`}>
              {signedIn ? "Console" : "Get started"}
            </Link>
            <button
              type="button"
              onClick={() => setMenuOpen((open) => !open)}
              aria-label="Toggle menu"
              aria-expanded={menuOpen}
              className="p-1 md:hidden"
            >
              {menuOpen ? <X className="size-5" /> : <Menu className="size-5" />}
            </button>
          </div>
        </div>

        {menuOpen && (
          <nav className={`border-t px-4 py-2 md:hidden ${RULE}`}>
            {NAV_LINKS.map((link) => (
              <a key={link.href} href={link.href} onClick={() => setMenuOpen(false)} className="block py-2 text-sm">
                {link.label}
              </a>
            ))}
          </nav>
        )}
      </header>

      <main>
        <section className={`${CONTAINER} grid items-center gap-12 py-16 lg:grid-cols-2 lg:py-24`}>
          <div>
            <h1 className="text-4xl font-semibold tracking-tight text-balance sm:text-5xl">
              Penetration testing run by AI agents, inside the scope you set.
            </h1>
            <p className={`mt-5 max-w-xl text-base leading-relaxed sm:text-lg ${MUTED}`}>
              SOMSCAN finds vulnerabilities with 45+ security tools, verifies them, and reports each one with its
              evidence.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link href={consoleHref} className={`${PRIMARY_BUTTON} h-10 px-5 text-sm`}>
                {signedIn ? "Open tasks" : "Start an assessment"}
              </Link>
              <Link href="/setup" className={`${SECONDARY_BUTTON} h-10 px-5 text-sm`}>
                Self-hosted setup
              </Link>
            </div>
          </div>

          <figure className={`overflow-hidden rounded-lg border ${RULE}`}>
            <figcaption
              className={`flex justify-between border-b bg-zinc-50 px-4 py-2.5 text-xs dark:bg-zinc-900 ${RULE} ${MUTED}`}
            >
              <span className="font-medium">Assessment run</span>
              <span>Example</span>
            </figcaption>
            <table className="w-full text-left text-sm">
              <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                {SAMPLE_RUN.map((row) => (
                  <tr key={row.stage}>
                    <th scope="row" className={`w-24 px-4 py-3 align-top font-normal ${MUTED}`}>
                      {row.stage}
                    </th>
                    <td className="px-4 py-3 font-mono text-xs leading-5">{row.result}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </figure>
        </section>

        <section id="capabilities" className={`scroll-mt-14 border-t ${RULE}`}>
          <div className={`${CONTAINER} grid gap-10 py-16 lg:grid-cols-[1fr_2fr]`}>
            <h2 className={HEADING}>What it does</h2>
            <dl className="grid gap-x-10 gap-y-8 sm:grid-cols-2">
              {CAPABILITIES.map((cap) => (
                <div key={cap.title}>
                  <dt className="font-semibold">{cap.title}</dt>
                  <dd className={`mt-1.5 text-sm leading-relaxed ${MUTED}`}>{cap.description}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>

        <section id="toolchain" className={`scroll-mt-14 border-t bg-zinc-50 dark:bg-zinc-900/40 ${RULE}`}>
          <div className={`${CONTAINER} grid gap-10 py-16 lg:grid-cols-[1fr_2fr]`}>
            <div>
              <h2 className={HEADING}>Toolchain</h2>
              <p className={`mt-3 text-sm leading-relaxed ${MUTED}`}>
                Agents call standard security tools directly. When a binary is missing, the Toolkiter agent installs and
                verifies it.
              </p>
            </div>
            <div className="min-w-0">
              <div className={`flex gap-6 overflow-x-auto border-b ${RULE}`}>
                {TOOLKIT_CATEGORIES.map((cat) => (
                  <button
                    key={cat.id}
                    type="button"
                    aria-pressed={activeCategory === cat.id}
                    onClick={() => setActiveCategory(cat.id)}
                    className={`-mb-px border-b-2 pb-3 text-sm font-medium whitespace-nowrap ${
                      activeCategory === cat.id
                        ? "border-blue-700 text-zinc-900 dark:border-blue-500 dark:text-white"
                        : "border-transparent text-zinc-500 hover:text-zinc-900 dark:hover:text-white"
                    }`}
                  >
                    {cat.label}
                  </button>
                ))}
              </div>
              <table className="w-full text-left text-sm">
                <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                  {currentTools.map((tool) => (
                    <tr key={tool.name}>
                      <th scope="row" className="w-40 py-3 pr-4 font-mono font-medium">
                        {tool.name}
                      </th>
                      <td className={`py-3 ${MUTED}`}>{tool.role}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <section id="workflow" className={`scroll-mt-14 border-t ${RULE}`}>
          <div className={`${CONTAINER} py-16`}>
            <h2 className={HEADING}>How an assessment works</h2>
            <ol className="mt-10 grid gap-8 md:grid-cols-3">
              {WORKFLOW_STEPS.map((step, index) => (
                <li key={step.title} className="border-t-2 border-zinc-900 pt-4 dark:border-zinc-100">
                  <h3 className="font-semibold">
                    {index + 1}. {step.title}
                  </h3>
                  <p className={`mt-2 text-sm leading-relaxed ${MUTED}`}>{step.description}</p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        <section id="security" className={`scroll-mt-14 border-t ${RULE}`}>
          <div className={`${CONTAINER} grid gap-10 py-16 lg:grid-cols-[1fr_2fr]`}>
            <div>
              <h2 className={HEADING}>Security and control</h2>
              <p className={`mt-3 text-sm leading-relaxed ${MUTED}`}>Only test systems you are authorized to assess.</p>
            </div>
            <ul className={`divide-y divide-zinc-200 border-y text-sm dark:divide-zinc-800 ${RULE}`}>
              {GUARDRAILS.map((item) => (
                <li key={item} className="py-4">
                  {item}
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section className={`border-t bg-zinc-50 dark:bg-zinc-900/40 ${RULE}`}>
          <div
            className={`${CONTAINER} flex flex-col items-start justify-between gap-5 py-12 sm:flex-row sm:items-center`}
          >
            <h2 className="text-xl font-semibold tracking-tight">Start your first scoped assessment.</h2>
            <Link href={consoleHref} className={`${PRIMARY_BUTTON} h-10 px-5 text-sm`}>
              {signedIn ? "Open console" : "Sign in"}
            </Link>
          </div>
        </section>
      </main>

      <footer className={`border-t ${RULE}`}>
        <div className={`${CONTAINER} flex flex-col justify-between gap-3 py-8 text-sm sm:flex-row ${MUTED}`}>
          <span>SOMSCAN. Open source under AGPL-3.0.</span>
          <div className="flex gap-5">
            <Link href="/login">Sign in</Link>
            <Link href="/setup">Setup</Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
