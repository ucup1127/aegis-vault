import { NextResponse } from "next/server";
import { createAuditLog, findDocumentById } from "@/lib/db";
import { getRequestClientInfo } from "@/lib/env";
import { verifyRequestSession } from "@/lib/session";
import { readEncryptedBlobStream } from "@/lib/storage";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const session = await verifyRequestSession(request);
  if (!session) {
    return NextResponse.json(
      { error: "Unauthorized: valid vault session required." },
      { status: 401 }
    );
  }

  const { id } = await context.params;
  if (!UUID_REGEX.test(id)) {
    return NextResponse.json(
      { error: "Invalid document ID." },
      { status: 400 }
    );
  }

  const document = await findDocumentById(id);
  if (!document) {
    return NextResponse.json(
      { error: "Document not found." },
      { status: 404 }
    );
  }

  let stream: ReadableStream<Uint8Array>;
  try {
    stream = await readEncryptedBlobStream(document.storagePath);
  } catch {
    return NextResponse.json(
      { error: "Encrypted blob is missing from storage." },
      { status: 404 }
    );
  }

  const { ipAddress, userAgent } = getRequestClientInfo(request);
  await createAuditLog({
    event: "DOC_DOWNLOAD",
    ipAddress,
    userAgent,
    documentId: document.id,
    metadata: {
      fileSize: document.fileSize,
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": `attachment; filename="${document.id}.enc"`,
      "Content-Length": String(document.fileSize),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
