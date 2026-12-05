export const HTTP_RESPONSE_LIMIT = 2 * 1024 * 1024;

// Count bytes after fetch decompresses the body, before UTF-8 decoding.
// The exporter embeds this function, so it only uses standard runtime APIs.
export async function readBoundedResponse(response: Response, limit = HTTP_RESPONSE_LIMIT): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const parts: string[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        void reader.cancel().catch(() => {});
        throw new Error('HTTP response exceeded the size limit');
      }
      parts.push(decoder.decode(value, { stream: true }));
    }
    parts.push(decoder.decode());
    return parts.join('');
  } finally {
    reader.releaseLock();
  }
}
