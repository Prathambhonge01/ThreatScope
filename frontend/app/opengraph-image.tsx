import { ImageResponse } from "next/og";

export const alt = "ThreatScope 3.0 — AI-Assisted Security Monitoring & Threat Detection";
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
          background: "#0D1117",
          color: "#E6EDF3",
          fontFamily: "sans-serif",
          border: "1px solid #30363D",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "16px" }}>
          <div
            style={{
              padding: "6px 14px",
              borderRadius: "6px",
              border: "1px solid #30363D",
              background: "#161B22",
              color: "#58A6FF",
              fontSize: "20px",
              fontWeight: 700,
            }}
          >
            ThreatScope v3.0.0
          </div>
          <div style={{ color: "#8B949E", fontSize: "20px" }}>
            Computer Engineering Project • Pratham Vijay Bhonge
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
          <div style={{ fontSize: "58px", fontWeight: 700, lineHeight: 1.1, color: "#E6EDF3" }}>
            An AI-assisted security monitoring and threat detection platform.
          </div>
          <div style={{ fontSize: "24px", color: "#8B949E", maxWidth: "960px" }}>
            Hybrid Rule + Scikit-Learn Detection • Isolated Detection Lab • Evidence-Grounded AI Analyst
          </div>
        </div>

        <div style={{ display: "flex", gap: "20px", fontSize: "19px", color: "#8B949E" }}>
          <span>Next.js 16 + FastAPI</span>
          <span>•</span>
          <span>PostgreSQL + Redis + Celery</span>
          <span>•</span>
          <span>Bajaj Institute of Technology, Wardha</span>
        </div>
      </div>
    ),
    { ...size }
  );
}
