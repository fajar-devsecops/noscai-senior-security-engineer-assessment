import express from "express";
import type { Request, Response } from "express";
import jwt from "jsonwebtoken";
import type { JwtPayload } from "jsonwebtoken";
import { db } from "../db";

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_ISSUER = process.env.JWT_ISSUER;
const JWT_AUDIENCE = process.env.JWT_AUDIENCE;

if (!JWT_SECRET || !JWT_ISSUER || !JWT_AUDIENCE) {
  throw new Error("Required JWT configuration is missing");
}

interface AuthPayload extends JwtPayload {
  userId: string;
  practiceId: string;
}

const SORT_COLUMNS = new Map<string, string>([
  ["created_at", "created_at"],
  ["title", "title"],
]);

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

router.get(
  "/api/v1/documents/:docId",
  async (req: Request, res: Response) => {
    try {
      const authorization = req.headers.authorization;
      const tokenMatch = authorization?.match(/^Bearer ([^\s]+)$/i);

      if (!tokenMatch) {
        return res.status(401).json({ error: "Unauthorized" });
      }

      const decoded = jwt.verify(tokenMatch[1], JWT_SECRET, {
        algorithms: ["HS256"],
        issuer: JWT_ISSUER,
        audience: JWT_AUDIENCE,
      });

      if (
        typeof decoded === "string" ||
        !isNonEmptyString(decoded.userId) ||
        !isNonEmptyString(decoded.practiceId) ||
        typeof decoded.exp !== "number"
      ) {
        return res.status(401).json({ error: "Unauthorized" });
      }

      const auth = decoded as AuthPayload;
      const { docId } = req.params;

      if (!isNonEmptyString(docId) || docId.length > 128) {
        return res.status(400).json({ error: "Invalid document ID" });
      }

      const sortInput = req.query.sort;

      if (sortInput !== undefined && typeof sortInput !== "string") {
        return res.status(400).json({ error: "Invalid sort parameter" });
      }

      const sortColumn = SORT_COLUMNS.get(sortInput ?? "created_at");

      if (!sortColumn) {
        return res.status(400).json({ error: "Invalid sort parameter" });
      }

      const result = await db.query(
        `SELECT id, title, created_at
         FROM clinic_documents
         WHERE id = $1
           AND practice_id = $2
         ORDER BY ${sortColumn} DESC
         LIMIT 1`,
        [docId, auth.practiceId]
      );

      if (!result.rows.length) {
        return res.status(404).json({ error: "Document not found" });
      }

      return res.json({
        document: result.rows[0],
      });
    } catch (err) {
      if (err instanceof jwt.JsonWebTokenError) {
        return res.status(401).json({ error: "Unauthorized" });
      }

      console.error("Document fetch failed", {
        errorType: err instanceof Error ? err.name : "UnknownError",
      });

      return res.status(500).json({
        error: "Internal server error",
      });
    }
  }
);

export default router;
