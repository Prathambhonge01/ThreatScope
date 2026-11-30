import { ImageResponse } from "next/og";

export const alt = "ThreatScope 3.0 — AI-Powered Cybersecurity Command Center";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          padding: "64px",
          background:
            "radial-gradient(circle at 18% 15%, rgba(0,217,255,0.22), transparent 45%), radial-gradient(circle at 82% 20%, rgba(139,92,246,0.25), transparent 45%), #050810",
          color: "#E2E8F0",
          fontFamily: "sans-serif",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "16px" }}>
          <div
            style={{
              padding: "8px 16px",
              borderRadius: "999px",
              border: "1px solid rgba(0,217,255,0.45)",
              background: "rgba(0,217,255,0.12)",
              color: "#00D9FF",
              fontSize: "20px",
              fontWeight: 700,
            }}
          >
            THREATSCOPE v3.0.0
          </div>
          <div style={{ color: "#94A3B8", fontSize: "20px" }}>
            Midnight Intelligence SOC Platform
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
          <div style={{ fontSize: "64px", fontWeight: 800, lineHeight: 1.08, color: "#FFFFFF" }}>
            See threats. Understand risks. Stay protected.
          </div>
          <div style={{ fontSize: "26px", color: "#94A3B8", maxWidth: "960px" }}>
            Hybrid Rule + ML Detection • Isolated Detection Lab • Evidence-Grounded AI SOC Analyst
          </div>
        </div>

        <div style={{ display: "flex", gap: "24px", fontSize: "20px", color: "#CBD5E1" }}>
          <span>Next.js 16 + FastAPI</span>
          <span>•</span>
          <span>Scikit-learn (16 Leak-Free Features)</span>
          <span>•</span>
          <span>MITRE ATT&amp;CK + Guardrails</span>
        </div>
      </div>
    ),
    { ...size }
  );
}

