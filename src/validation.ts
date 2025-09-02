import { z } from "zod";

export const CredentialsSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8), // 最低8文字
});

export type Credentials = z.infer<typeof CredentialsSchema>;
