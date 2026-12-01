import { FastifyReply, FastifyRequest } from "fastify";
import { prismaClient } from "../prisma";
import { Users } from "../type-object/user-type";
import * as bcrypt from "bcrypt";
import { randomInt } from "crypto";

const SALT = process.env.SALT;

const sendGrid = require("@sendgrid/mail");
sendGrid.setApiKey(process.env.SENDGRID_API_KEY);

export const sendConfirmationEmail = function ({ toUser, hash }) {
  const message = {
    from: "thegarage-backend <r.almatrafi@thegarage.sa>",
    to: toUser.email,
    subject: "Activate Account",
    html: `
      <h3> Hello ${toUser.name} </h3>
      <p>To activate your account please follow this link: <a target="_" href="${process.env.DOMAIN}/api/activate/user/${hash}">${process.env.DOMAIN}/activate </a></p>
    `,
  };

  return sendGrid.send(message);
};

export const Register = async (
  request: FastifyRequest,
  reply: FastifyReply
) => {
  const user = request.body as Users;

  const hashedPassword = await bcrypt.hash(user.password, Number(SALT));
  const users = await prismaClient.user.findUnique({
    where: {
      email: user.email.toLowerCase(),
    },
  });
  if (users) {
    reply.send("user already exists");
  } else {
    await prismaClient.user.create({
      data: {
        name: user.name,
        mobile: user.mobile,
        password: hashedPassword,
        email: user.email.toLowerCase(),
      },
    });

    reply.send("Registered");
  }
};
export const Login = async (request: FastifyRequest, reply: FastifyReply) => {
  const user = request.body as Users;
  const User = await prismaClient.user.findUnique({
    where: {
      email: user.email.toLowerCase(),
    },
  });

  if (!User) {
    return reply.send("user not found");
  }
  const checkPassword = await bcrypt.compare(user.password, User.password);
  if (!checkPassword) {
    return reply.send("password incorrect");
  }
  if (!User.isActive) {
    return reply.send("user is not active");
  }
  const token = await reply.jwtSign(
    {
      id: User.id,
      role: User.role,
    },
    { expiresIn: "2h" }
  );
  const result = {
    name: User.name,
    id: User.id,
    token,
  };
  reply.send(result);
};

export const findUser = async (req, res) => {
  const hash = req.params.hash;

  await prismaClient.user.update({
    where: {
      id: hash,
    },
    data: {
      isActive: true,
    },
  });

  res.send({ message: "Your account is activated" });
};

export const sendMail = async (req, res) => {
  const user = req.body as Users;

  try {
    const userData = await prismaClient.user.findUnique({
      where: {
        email: user.email,
      },
    });

    if (userData) {
      let otp = randomInt(100000, 1000000);
      const messageData = {
        to: user.email,
        from: "thegarage-backend <r.almatrafi@thegarage.sa>",
        subject: "Email for reset password",
        text: `your otp for reset password is `,
        html: `<h1>${otp}</h1>`,
      };

      await prismaClient.user.update({
        where: {
          email: user.email,
        },
        data: {
          otp: otp,
        },
      });
      await sendGrid.send(messageData);
    }
    await res.send({ message: "If the email exists, an OTP was sent" });
  } catch (error) {
    res.status(400).send(error);
  }
};

export const verifyOTP = async (req, res) => {
  try {
    const email = req.params.email;
    const { otp } = req.body;
    const user = await prismaClient.user.findUnique({
      where: {
        email: email,
      },
    });

    if (user && user.otp !== 0 && user.otp === Number(otp)) {
      await res.send({ otp: "otp correct" });
    } else {
      res.send({ otp: "otp not correct" });
    }
  } catch (error) {
    await res.send({ msg: `ERRRor ${error.message}` });
  }
};

export const resetPassword = async (req, res) => {
  try {
    const { email, otp, password } = req.body;
    const user = await prismaClient.user.findUnique({ where: { email } });
    if (!user || user.otp === 0 || user.otp !== Number(otp)) {
      return res.code(400).send({ otp: "otp not correct" });
    }

    const newPassword = await bcrypt.hash(password, 10);

    await prismaClient.user.update({
      where: {
        id: user.id,
      },
      data: {
        password: newPassword,
        otp: 0,
      },
    });

    res.send({ message: "Password reset" });
  } catch (err) {
    res.send({ err });
  }
};

export const getUser = async (request: FastifyRequest, reply: FastifyReply) => {
  if ((request.user as { role?: string }).role !== "admin") {
    return reply.code(403).send("Not authorized");
  }
  return prismaClient.user.findMany({
    select: { id: true, name: true, email: true, mobile: true, isActive: true, role: true, registeredAt: true },
  });
};
export const editProfile = async (
  request: FastifyRequest,
  reply: FastifyReply
) => {
  const user = request.body as Users;
  const { id } = request.user as { id: string };

  return await prismaClient.user.update({
    where: { id },
    data: {
      name: user.name,
      mobile: user.mobile,
    },
    select: { id: true, name: true, email: true, mobile: true },
  });
};
export const editPassword = async (
  request: FastifyRequest,
  reply: FastifyReply
) => {
  const user = request.body as Users;
  const { id } = request.user as { id: string };
  const User = await prismaClient.user.findUnique({
    where: { id: id },
  });

  const checkPassword = await bcrypt.compare(user.oldPassword, User.password);
  if (!checkPassword) {
    return reply.code(400).send("password incorrect");
  }
  const hashedPassword = await bcrypt.hash(user.password, Number(SALT));
  await prismaClient.user.update({
    where: { id: User.id },
    data: {
      password: hashedPassword,
    },
  });
  return { message: "Password changed" };
};
