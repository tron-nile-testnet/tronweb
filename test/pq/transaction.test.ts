import { describe, expect, it, vi } from 'vitest';
import { TronWeb, Trx, utils } from '../setup/TronWeb.js';
import { createPQSigner } from '../../src/pq/index.js';
import { genContractAddress } from '../../src/lib/TransactionBuilder/helper.js';

const signer = createPQSigner({ scheme: 'ML_DSA_44', privateKey: '11'.repeat(32) });
const ecdsaKey = '33'.repeat(32);
const receiver = TronWeb.address.fromPrivateKey(ecdsaKey) as string;
const blockHeader = {
    ref_block_bytes: '0001',
    ref_block_hash: '0102030405060708',
    timestamp: 1_700_000_000_000,
    expiration: 1_700_000_060_000,
};
const local = { txLocal: true };

describe.each(['pure PQ', 'mixed'])('%s transactions', (mode) => {
    async function setup() {
        const tronWeb = new TronWeb({ fullHost: 'http://localhost' });
        const { trx, transactionBuilder: builder } = tronWeb;
        const request = vi.spyOn(tronWeb.fullNode, 'request').mockResolvedValue({ result: true });
        const transfer = await builder.sendTrx(receiver, 10, signer.address, { blockHeader });
        const memo = await builder.addUpdateData(transfer, 'memo', 'utf8', local);
        const tx = await builder.extendExpiration(memo, 60, local);
        const pq = await trx.signPQ(tx, signer);
        const signed = mode === 'mixed' ? await trx.sign(pq, ecdsaKey, true, true) : pq;
        return { builder, trx, signed, request };
    }

    it('preserves signatures on local rebuild and refuses changes to the signed data', async () => {
        const { builder, signed, request } = await setup();
        const rebuilt = await builder.newTxID(signed, local);
        expect(rebuilt.txID).toBe(signed.txID);
        expect(rebuilt.raw_data_hex).toBe(signed.raw_data_hex);
        expect(rebuilt.pq_auth_sig).toEqual(signed.pq_auth_sig);
        expect(Trx.pqRecover(rebuilt)).toEqual([signer.address]);
        if (rebuilt.signature) {
            expect(rebuilt.signature).toEqual(signed.signature);
            expect(Trx.ecRecover({ ...rebuilt, signature: rebuilt.signature })).toBe(receiver);
        }
        expect(Object.hasOwn(rebuilt, 'signature')).toBe(mode === 'mixed');
        await expect(builder.extendExpiration(rebuilt, 60, local)).rejects.toThrow('signed transaction');
        await expect(builder.addUpdateData(rebuilt, 'new memo', 'utf8', local)).rejects.toThrow('signed transaction');
        expect(request).not.toHaveBeenCalled();
    });

    it('broadcasts and returns the same validated snapshot even if the caller changes the PQ entries', async () => {
        const { trx, signed, request } = await setup();
        const readSignatures = vi.fn().mockReturnValueOnce(signed.pq_auth_sig).mockReturnValue([]);
        const result = await trx.broadcast({
            ...signed,
            get pq_auth_sig() {
                return readSignatures();
            },
        });
        expect(readSignatures).toHaveBeenCalledTimes(1);
        expect(request).toHaveBeenCalledExactlyOnceWith('wallet/broadcasttransaction', signed, 'post');
        expect(result.transaction).toBe(request.mock.calls[0][1]);
        expect(result.transaction.pq_auth_sig).not.toBe(signed.pq_auth_sig);
    });

    it('rejects invalid contract counts and auths before sending', async () => {
        const { trx, signed, request } = await setup();
        const { raw_data } = signed;
        for (const contract of [[], [...raw_data.contract, ...raw_data.contract]]) {
            await expect(trx.sendRawTransaction({ ...signed, raw_data: { ...raw_data, contract } })).rejects.toThrow(
                'exactly one contract'
            );
        }
        const invalid = { ...signed, raw_data: { ...raw_data, auths: [{ permission_name: '01' }] } };
        await expect(trx.sendRawTransaction(invalid)).rejects.toThrow('auths are not supported');
        expect(request).not.toHaveBeenCalled();
    });
});

it('recomputes the deployment address before PQ signing and preserves it through a local rebuild', async () => {
    const { transactionBuilder: builder, trx } = new TronWeb({ fullHost: 'http://localhost' });
    const deployment = await builder.createSmartContract(
        { abi: [{ type: 'constructor', stateMutability: 'nonpayable' }], bytecode: '60006000f3', blockHeader },
        signer.address
    );
    const updated = await builder.extendExpiration(deployment, 60, local);
    expect(updated.contract_address).not.toBe(deployment.contract_address);
    expect(updated.contract_address).toBe(genContractAddress(TronWeb.address.toHex(signer.address), updated.txID));
    const rebuilt = await builder.newTxID(await trx.signPQ(updated, signer), local);
    expect(rebuilt.contract_address).toBe(updated.contract_address);
    expect(utils.transaction.txCheck(rebuilt)).toBe(true);
    expect(Trx.pqRecover(rebuilt)).toEqual([signer.address]);
});

it('verifies a PQ-signed TRC10 issuance after deserializing multiple frozen supplies and bandwidth usage', async () => {
    const { transactionBuilder: builder, trx } = new TronWeb({ fullHost: 'http://localhost' });
    const saleStart = Date.now() + 60_000;
    const token = await builder.createToken(
        {
            name: 'TestToken',
            abbreviation: 'TST',
            description: 'Local test',
            url: 'https://example.com',
            totalSupply: 1000,
            trxRatio: 1,
            tokenRatio: 10,
            saleStart,
            saleEnd: saleStart + 86_400_000,
            frozenSupply: [
                { frozenAmount: 10, frozenDays: 1 },
                { frozenAmount: 20, frozenDays: 2 },
            ],
            blockHeader,
        },
        signer.address
    );
    const value = token.raw_data.contract[0].parameter.value;
    value.public_free_asset_net_usage = 123;
    value.public_latest_free_net_time = blockHeader.timestamp;
    const signed = await trx.signPQ(await builder.newTxID(token, local), signer);
    const raw_data = utils.deserializeTx.deserializeTransaction('AssetIssueContract', signed.raw_data_hex);
    expect(raw_data.contract[0].parameter.value.frozen_supply).toEqual(value.frozen_supply);
    expect(Trx.pqRecover({ ...signed, raw_data })).toEqual([signer.address]);
});
