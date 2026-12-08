export function handleLabRequest(
  req: { url?: string },
  res: {
    writeHead(status: number, headers: Record<string, string>): void;
    end(body?: string): void;
  }
): void;

export function createTestLabServer(): {
  listen(port: number, host: string, cb: () => void): void;
  address(): { port: number } | string | null;
  close(cb: () => void): void;
};
