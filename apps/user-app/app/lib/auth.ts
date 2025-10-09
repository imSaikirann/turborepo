import NextAuth from "next-auth";
import CredentialsProvider from "next-auth/providers/credentials";
import bcrypt from "bcrypt";
import db from "@repo/db/client";

export const authOptions = {
  providers: [
    CredentialsProvider({
      name: "Credentials",
      credentials: {
        phone: { label: "Phone number", type: "text" },
        password: { label: "Password", type: "password" }
      },
      async authorize(credentials) {
        if (!credentials?.phone || !credentials?.password) return null;

        const existingUser = await db.user.findFirst({
          where: { number: credentials.phone }
        });

        if (existingUser) {
          const isValid = await bcrypt.compare(credentials.password, existingUser.password);
          if (!isValid) return null;
          return {
            id: existingUser.id.toString(),
            name: existingUser.name,
            email: existingUser.number
          };
        }

        const hashedPassword = await bcrypt.hash(credentials.password, 10);
        const newUser = await db.user.create({
          data: { number: credentials.phone, password: hashedPassword }
        });

        return { id: newUser.id.toString(), name: newUser.name, email: newUser.number };
      }
    })
  ],
 

};

export default NextAuth(authOptions);
