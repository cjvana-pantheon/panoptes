# syntax=docker/dockerfile:1
ARG NODE_IMAGE=node:24-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f

FROM ${NODE_IMAGE} AS build
RUN echo build

FROM build AS test
FROM --platform=linux/amd64 registry.example.com:5000/team/base AS other
FROM scratch
FROM denoland/deno:2.9.5
