import { randomUUID } from "node:crypto";

export type StoreAction =
  | { kind: "add"; name: string; files: Record<string, Buffer | string> }
  | { kind: "remove"; name: string };

export class Confirmations {
  private readonly pending = new Map<number, {
    id: string; chat: number; message: number; action: StoreAction;
  }>();

  async offer(user: number, chat: number, action: StoreAction, send: (id: string) => Promise<{ message_id: number }>) {
    const id = randomUUID();
    const message = await send(id);
    this.pending.set(user, { id, chat, message: message.message_id, action });
  }

  take(user: number, chat: number, message: number, id: string): StoreAction | undefined {
    const found = this.pending.get(user);
    if (!found || found.id !== id || found.chat !== chat || found.message !== message) return;
    this.pending.delete(user);
    return found.action;
  }
}
