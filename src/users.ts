import bcrypt from "bcryptjs";
import { prisma } from "./lib/prisma";

export type User = { id: string; email: string; passwordHash: string };

export async function createUser(email: string, password: string): Promise<User> {
  // すでに存在するか確認
  const exists = await prisma.user.findUnique({ where: { email } });
  if (exists) throw new Error("DUPLICATE_EMAIL");

  const salt = await bcrypt.genSalt(12);
  const passwordHash = await bcrypt.hash(password, salt);

  const user = await prisma.user.create({
    data: { email, passwordHash },
  });
  return user;
}

export async function findUserByEmail(email: string) {
  return prisma.user.findUnique({ where: { email } });
}

export async function verifyPassword(password: string, hash: string) {
  return bcrypt.compare(password, hash);
}
