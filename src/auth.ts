import jwt from "jsonwebtoken";
import { Request, Response, NextFunction } from "express";
import { CredentialsSchema } from "./validation";
import { createUser, findUserByEmail, verifyPassword } from "./users";

// TODO: 後で .env 化（いまは学習用）
const JWT_SECRET = "dev_secret_change_me";
const ACCESS_TTL = "15m";

export async function registerHandler(req: Request, res: Response) {
  const parsed = CredentialsSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });

  const { email, password } = parsed.data;
  try {
    const user = await createUser(email, password);
    return res.status(201).json({ id: user.id, email: user.email });
  } catch (e: any) {
    if (e?.message === "DUPLICATE_EMAIL") return res.status(409).json({ error: "Email already in use" });
    return res.status(500).json({ error: "Internal error" });
  }
}

export async function loginHandler(req: Request, res: Response) {
  const parsed = CredentialsSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });

  const { email, password } = parsed.data;
  const user = await findUserByEmail(email);
  if (!user) return res.status(401).json({ error: "Invalid credentials" });

  const ok = await verifyPassword(password, user.passwordHash);
  if (!ok) return res.status(401).json({ error: "Invalid credentials" });

  const token = jwt.sign({ sub: user.id }, JWT_SECRET, { expiresIn: ACCESS_TTL });
  return res.json({ accessToken: token, user: { id: user.id, email: user.email } });
}

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  const auth = req.headers.authorization;
  if (!auth?.startsWith("Bearer ")) return res.status(401).json({ error: "Unauthorized" });
  const token = auth.slice("Bearer ".length);
  try {
    const payload = jwt.verify(token, JWT_SECRET) as { sub: string };
    (req as any).userId = payload.sub;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}
