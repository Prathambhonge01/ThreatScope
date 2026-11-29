import type { Metadata } from "next";
import { Suspense } from "react";
import { Inter, Space_Grotesk, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { AuthProvider } from "@/lib/auth-context";
import { UiPreferencesProvider } from "@/lib/ui-preferences";
import { ToastProvider } from "@/components/ToastProvider";
import { AppShell } from "@/components/AppShell";

const inter = Inter({
  variable: "--font-inter",
  subsets: ["latin"],
});

const spaceGrotesk = Space_Grotesk({
  variable: "--font-space-grotesk",
  subsets: ["latin"],
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-jetbrains-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "ThreatScope 2.0 — AI-Powered Cybersecurity Command Center",
  description: "Real-time security monitoring, ML threat detection, and evidence-grounded AI investigations.",
  icons: {
    icon: "/favicon.svg",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      data-theme="dark"
      className={`${inter.variable} ${spaceGrotesk.variable} ${jetbrainsMono.variable} h-full antialiased dark ts-effects-enabled`}
    >
      <body className="min-h-full bg-[var(--bg-canvas)] text-[var(--text-primary)] selection:bg-[#00D9FF]/25 selection:text-white">
        <UiPreferencesProvider>
          <ToastProvider>
            <AuthProvider>
              <Suspense fallback={<div className="min-h-screen bg-[var(--bg-canvas)]" />}>
                <AppShell>{children}</AppShell>
              </Suspense>
            </AuthProvider>
          </ToastProvider>
        </UiPreferencesProvider>
      </body>
    </html>
  );
}
