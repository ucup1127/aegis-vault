import { NextResponse } from "next/server";
import {
  createAuditLog,
  deleteDocumentRecord,
  findDocumentById,
} from "@/lib/db";
import { getRequestClientInfo } from "@/lib/env";
import { verifyRequestSession } from "@/lib/session";
import { deleteEncryptedBlob } from "@/lib/storage";

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function DELETE(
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

  await deleteEncryptedBlob(document.storagePath);
  await deleteDocumentRecord(document.id);

  const { ipAddress, userAgent } = getRequestClientInfo(request);
  await createAuditLog({
    event: "DOC_DELETE",
    ipAddress,
    userAgent,
    metadata: {
      deletedDocumentId: document.id,
      category: document.category,
    },
  });

  return NextResponse.json(
    { deleted: true, id: document.id },
    { status: 200 }
  );
}
