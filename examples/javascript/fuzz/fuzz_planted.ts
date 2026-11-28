// A TypeScript target: bughunt compiles it, with what it imports, then runs the result.
import * as shop from "../shop";

export function fuzz(data: Buffer): void {
	shop.firstField(data);
}
