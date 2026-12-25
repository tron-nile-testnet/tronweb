import { Permission } from './Contract.js';
import { SignedTransaction, TransactionWrapper } from './Transaction.js';

export interface APIReturnedPermission extends Omit<Permission, 'type'> {
    type?: string;
}
export interface BlockHeaderRawData {
    number: number;
    txTrieRoot: string;
    witness_address: string;
    parentHash: string;
    version: number;
    timestamp: number;
}
export interface BlockHeader {
    raw_data: BlockHeaderRawData;
    /** A PQ witness supplies pq_auth_sig in place of witness_signature. */
    witness_signature?: string;
    /** Singular (not an array) at block-header level, unlike transactions. */
    pq_auth_sig?: {
        scheme: string;
        public_key: string;
        signature: string;
    };
}
export interface BlockWithoutDetail {
    blockID: string;
    block_header: BlockHeader;
}

export interface GetTransactionResponse extends Omit<SignedTransaction, 'visible' | 'signature'> {
    /** Pure PQ transactions can omit this array. Mixed transactions carry both signature fields. */
    signature?: string[];
    visible?: boolean;
    ret: [
        {
            contractRet: string;
        },
    ];
}

export interface Block {
    blockID: string;
    /** If a block has 0 transaction, this prop will be undefined */
    transactions?: GetTransactionResponse[];
    block_header: BlockHeader;
}

export interface GetSignWeightResponse {
    permission: APIReturnedPermission;
    result: {
        code: string;
    };
    transaction: TransactionWrapper;
}

export interface BlockHeaderRef {
    ref_block_bytes: string;
    ref_block_hash: string;
    expiration: number;
    timestamp: number;
}
