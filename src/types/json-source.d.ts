// Narrow ES2025/Node 26 declaration for JSON.parse reviver context.source
// so lossless 64-bit integer preservation typechecks cleanly without @ts-ignore or as any.
interface JSONParseReviverContext {
  source?: string;
}

interface JSON {
  parse(
    text: string,
    reviver?: (this: unknown, key: string, value: unknown, context: JSONParseReviverContext) => unknown
  ): unknown;
}
