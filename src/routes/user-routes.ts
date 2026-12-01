import { FastifyInstance } from "fastify";
import { Users } from "../type-object/user-type";
import * as controller from "../controllers";
import { Type } from "@fastify/type-provider-typebox";
import { authorization, authentication } from "../hooks/auth";
import { addPost } from "../controllers/post";
("../hooks/auth");

export default async (server: FastifyInstance) => {
  server.route({
    method: "POST",
    url: "/userRegister",
    schema: {
      summary: "user signup",
      tags: ["user"],
      body: Users,
    },

    handler: controller.Register,
  });
  server.route({
    method: "POST",
    url: "/userLogin",
    schema: {
      summary: "user login",
      tags: ["user"],
      body: {
        email: Type.String(),
        password: Type.String(),
      },
    },
    handler: controller.Login,
  });
  server.route({
    method: "PUT",
    url: "/editProfile",
    schema: {
      summary: "Edit user profile",
      tags: ["user"],
      body: {
        email: Type.Optional(Type.String()),
        mobile: Type.Optional(Type.Integer()),
        name: Type.Optional(Type.String()),
      },
    },
    onRequest: authentication.authenticate,
    handler: controller.editProfile,
  });
  server.route({
    method: "PUT",
    url: "/editPassword",
    schema: {
      summary: "Edit user password",
      tags: ["user"],
      body: {
        password: Type.Optional(Type.String()),
        oldPassword: Type.Optional(Type.String()),
      },
    },
    onRequest: authentication.authenticate,

    handler: controller.editPassword,
  });

  server.route({
    method: "GET",
    url: "/users",
    schema: {
      summary: "get user",
      tags: ["user"],
    },
    onRequest: authentication.authenticate,

    handler: controller.getUser,
  });

  server.route({
    method: "GET",
    url: "/api/activate/user/:hash",
    schema: {
      summary: "user Activate",
      tags: ["user"],
    },

    handler: controller.findUser,
  });

  server.route({
    method: "POST",
    url: "/ForgetPassword",
    schema: {
      summary: "ForgetPassword",
      tags: ["user"],
      body: Type.Object({
        email: Type.String(),
      }),
    },
    handler: controller.sendMail,
  });

  server.route({
    method: "POST",
    url: "/verifyOTP/:email",
    schema: {
      summary: "verifyOTP",
      tags: ["user"],
      body: Type.Object({
        otp: Type.String(),
      }),
    },
    handler: controller.verifyOTP,
  });

  server.route({
    method: "PUT",
    url: "/resetPassword",
    schema: {
      summary: "resetPassword",
      tags: ["user"],
      body: Type.Object({
        email: Type.String(),
        otp: Type.String(),
        password: Type.String(),
      }),
    },
    handler: controller.resetPassword,
  });
};
