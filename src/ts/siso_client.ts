/**
 * siso_client.ts — Live Multiplexed TCP SISO-RPC Runtime Transport Client
 *
 * Implements ServerTransport for defineServerBlueprint().buildSession(tenant, transport):
 *   - Persistent non-blocking TCP connection (:9092)
 *   - Multiplexed 'S','X' request/response correlation by reqId
 *   - Separates unsolicited server TX_STREAM pushes (reqId = 0) -> rx listeners
 *   - Handles reliable TX_CMD server pushes -> invokes handler & sends ACTION_ACK automatically
 */

import { ERR_BAD_MAGIC } from './siso_client_errors';
import {
  ACTION_HDR_BYTES,
  ErrCode,
  REG,
  SISO_RPC_HDR_BYTES,
  SisoRpcFlags,
} from './reg_symbols';
import {
  DbResponseHeader,
  SisoRpcFrame,
  decodeDbResponseHeader,
  decodeSisoRpc,
  encodeSisoRpc,
} from './wire_codec';
import type { ServerTransport } from './schema_sdk';

declare const require: (id: string) => unknown;

interface NetSocket {
  write(chunk: Uint8Array): void;
  end(): void;
  destroy(): void;
  on(ev: string, fn: (...args: unknown[]) => void): void;
}

export interface RxPushDelta {
  seq: number;
  entityReg: number;
  recordId: number;
  op: number;
}

export type TxCmdHandler = (cmdId: number, payload: Uint8Array, frame: SisoRpcFrame) => void | Promise<void>;

export class SisoTcpClient implements ServerTransport {
  private readonly host: string;
  private readonly port: number;
  private sock: NetSocket | null = null;
  private rxBuf = new Uint8Array(0);
  private readonly inFlight = new Map<number, { resolve: (b: Uint8Array) => void; reject: (e: Error) => void }>();
  private readonly rxHandlers = new Map<number, Set<(pkt: Uint8Array) => void>>();
  private cmdHandler: TxCmdHandler | null = null;
  private nextClientReqId = 1000;

  constructor(host = '127.0.0.1', port = 9092) {
    this.host = host;
    this.port = port;
  }

  connect(): Promise<void> {
    const net = require('node:net') as { createConnection(opts: { host: string; port: number }, cb: () => void): NetSocket };
    return new Promise((resolve, reject) => {
      let settled = false;
      const sock = net.createConnection({ host: this.host, port: this.port }, () => {
        settled = true;
        resolve();
      });
      this.sock = sock;
      sock.on('data', (chunk: unknown) => {
        if (chunk instanceof Uint8Array) this.onData(chunk);
      });
      sock.on('error', (err: unknown) => {
        const e = err instanceof Error ? err : new Error(String(err));
        if (!settled) {
          settled = true;
          reject(e);
        }
        for (const [, p] of this.inFlight) p.reject(e);
        this.inFlight.clear();
      });
    });
  }

  onTxCommand(handler: TxCmdHandler): void {
    this.cmdHandler = handler;
  }

  async authenticate(binaryToken: string): Promise<ErrCode> {
    const body = new TextEncoder().encode(binaryToken);
    const reqId = this.nextClientReqId++;
    const pkt = encodeSisoRpc({ reqId, reg: REG.AUTH_CTRL, flags: SisoRpcFlags.HAS_BODY, status: 0, body });
    const rep = await this.sendRpc(pkt);
    return decodeSisoRpc(rep).status as ErrCode;
  }

  sendRpc(frameBytes: Uint8Array): Promise<Uint8Array> {
    if (!this.sock) return Promise.reject(new Error('SisoTcpClient not connected'));
    const hdr = decodeSisoRpc(frameBytes);
    return new Promise((resolve, reject) => {
      this.inFlight.set(hdr.reqId, { resolve, reject });
      this.sock!.write(frameBytes);
    });
  }

  async dispatchTxCmd(targetEntityReg: number, body: Uint8Array): Promise<DbResponseHeader> {
    const out = new Uint8Array(2 + body.byteLength);
    new DataView(out.buffer).setUint16(0, targetEntityReg, true);
    out.set(body, 2);
    const reqId = this.nextClientReqId++;
    const pkt = encodeSisoRpc({
      reqId,
      reg: REG.TX_CMD_CTRL,
      flags: SisoRpcFlags.AUTH_REQUIRED | SisoRpcFlags.TX_CMD_ACK | SisoRpcFlags.HAS_BODY,
      status: 0,
      body: out,
    });
    const rep = decodeSisoRpc(await this.sendRpc(pkt));
    return decodeDbResponseHeader(rep.body);
  }

  subscribeRx(entityReg: number, tenantHash: number, lastSeq: number, onDelta: (pkt: Uint8Array) => void): () => void {
    let set = this.rxHandlers.get(entityReg);
    if (!set) {
      set = new Set();
      this.rxHandlers.set(entityReg, set);
    }
    set.add(onDelta);

    const body = new Uint8Array(10);
    const dv = new DataView(body.buffer);
    dv.setUint32(0, tenantHash >>> 0, true);
    dv.setUint16(4, entityReg & 0xffff, true);
    dv.setUint32(6, lastSeq >>> 0, true);

    const reqId = this.nextClientReqId++;
    const pkt = encodeSisoRpc({ reqId, reg: REG.RX_SUB_CTRL, flags: SisoRpcFlags.HAS_BODY, status: 0, body });
    void this.sendRpc(pkt).catch(() => {});

    return () => {
      this.rxHandlers.get(entityReg)?.delete(onDelta);
    };
  }

  close(): void {
    if (this.sock) {
      this.sock.end();
      this.sock = null;
    }
    this.rxHandlers.clear();
  }

  private onData(chunk: Uint8Array): void {
    const merged = new Uint8Array(this.rxBuf.byteLength + chunk.byteLength);
    merged.set(this.rxBuf, 0);
    merged.set(chunk, this.rxBuf.byteLength);
    this.rxBuf = merged;

    while (this.rxBuf.byteLength >= SISO_RPC_HDR_BYTES) {
      if (this.rxBuf[0] !== 0x53 || this.rxBuf[1] !== 0x58) {
        this.rxBuf = new Uint8Array(0);
        throw ERR_BAD_MAGIC();
      }
      const dv = new DataView(this.rxBuf.buffer, this.rxBuf.byteOffset, this.rxBuf.byteLength);
      const bodyLen = dv.getUint32(12, true);
      const total = SISO_RPC_HDR_BYTES + bodyLen;
      if (this.rxBuf.byteLength < total) break;

      const rawFrame = this.rxBuf.slice(0, total);
      this.rxBuf = this.rxBuf.subarray(total);
      const frame = decodeSisoRpc(rawFrame);

      if (frame.reg === REG.TX_STREAM_CTRL && frame.reqId === 0) {
        this.handleStreamPush(frame);
        continue;
      }
      if (frame.reg === REG.TX_CMD_CTRL && (frame.flags & SisoRpcFlags.TX_CMD_ACK) !== 0 && !this.inFlight.has(frame.reqId)) {
        this.handleIncomingTxCmd(frame);
        continue;
      }

      const waiter = this.inFlight.get(frame.reqId);
      if (waiter) {
        this.inFlight.delete(frame.reqId);
        waiter.resolve(rawFrame);
      }
    }
  }

  private handleStreamPush(frame: SisoRpcFrame): void {
    if (frame.body.byteLength < ACTION_HDR_BYTES) return;
    const dr = decodeDbResponseHeader(frame.body);
    const entityReg = dr.rowCount;
    const exact = this.rxHandlers.get(entityReg);
    if (exact) {
      for (const cb of exact) cb(frame.body);
    }
    const wild = this.rxHandlers.get(0);
    if (wild) {
      for (const cb of wild) cb(frame.body);
    }
  }

  private handleIncomingTxCmd(frame: SisoRpcFrame): void {
    if (this.cmdHandler) void this.cmdHandler(frame.reqId, frame.body, frame);
    if (this.sock) {
      const ackPkt = encodeSisoRpc({ reqId: frame.reqId, reg: REG.ACTION_ACK, flags: 0, status: 0, body: new Uint8Array(0) });
      this.sock.write(ackPkt);
    }
  }
}
