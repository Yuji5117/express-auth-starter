import express from "express";
import helmet from "helmet";
import cors from "cors";
import { loginHandler, registerHandler, requireAuth } from "./auth";

const app = express();

app.use(helmet());
app.use(express.json());
app.use(cors({ origin: ["http://localhost:3000"], credentials: false }));

app.get("/health", (_req, res) => res.json({ ok: true }));

// 認証系
app.post("/register", registerHandler);
app.post("/login", loginHandler);

// 保護リソース
app.get("/profile", requireAuth, (req, res) => {
  const userId = (req as any).userId as string;
  return res.json({ user: { id: userId } });
});

const port = process.env.PORT || 8080;
app.listen(port, () => console.log(`Server running http://localhost:${port}`));
