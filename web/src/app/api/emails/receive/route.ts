import { NextRequest, NextResponse } from "next/server";

const API_BASE_URL =
  process.env.FASTAPI_INTERNAL_URL ||
  process.env.NEXT_PUBLIC_API_BASE_URL ||
  "http://localhost:8000";

/**
 * Layer 1 proxy route: forwards incoming email JSON envelopes directly to
 * the Python FastAPI receive service (`POST /api/receive`).
 * Contains zero normalization, classification, or workflow logic.
 */
export async function POST(request: NextRequest) {
  let payload: unknown;
  try {
    payload = await request.json();
  } catch {
    return NextResponse.json(
      { status: "rejected", rejection_reasons: ["invalid_json_body"] },
      { status: 400 }
    );
  }

  try {
    const upstream = await fetch(`${API_BASE_URL}/api/receive`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      cache: "no-store",
    });
    const data = await upstream.json();
    return NextResponse.json(data, { status: upstream.status });
  } catch {
    return NextResponse.json(
      {
        status: "rejected",
        rejection_reasons: ["receive_api_unreachable"],
      },
      { status: 502 }
    );
  }
}
