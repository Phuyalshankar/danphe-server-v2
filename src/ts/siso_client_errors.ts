import { ErrCode } from './reg_symbols';
import { WireContractError } from './wire_codec';

export function ERR_BAD_MAGIC(): WireContractError {
  return new WireContractError(ErrCode.ERR_BAD_MAGIC, 'Invalid SX stream magic');
}
