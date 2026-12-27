/** UI account shape. Authentication material is owned by Rust and never stored in the web view. */
export type Account = { username: string };

export const validNick = (nick: string) => /^[A-Za-z0-9_]{3,16}$/.test(nick);
