/**
 * Every address a notice can link to. It is written out here because importing it from
 * `@panoptes/core/inbox` makes the startup code depend on an inbox chunk.
 */
export const NOTICE_HREF =
  /^\/(?:alerts|cases|cloud-posture\/runtime|events|jobs|providers|reports|(?:findings|cases|response)\/[a-f0-9-]{36})$/;
