import { describe, expect, expectTypeOf, it, vi } from 'vitest';
import { TronWeb } from '../setup/TronWeb.js';

const owner = '41' + '12'.repeat(20);

function setup() {
    const tronWeb = new TronWeb({ fullHost: 'http://localhost' });
    const solidity = vi.spyOn(tronWeb.solidityNode, 'request').mockResolvedValue({ max_size: 1234567 });
    const full = vi.spyOn(tronWeb.fullNode, 'request').mockResolvedValue({ max_size: '9007199254740993' });
    return { trx: tronWeb.trx, solidity, full };
}

describe('getCanDelegatedMaxSize with PQ signatures', () => {
    it('sends pq_scheme to the SolidityNode by default', async () => {
        const { trx, solidity } = setup();
        const result = await trx.getCanDelegatedMaxSize(TronWeb.address.fromHex(owner), 'BANDWIDTH', {
            pqScheme: 'FN_DSA_512',
        });
        expect(solidity).toHaveBeenCalledExactlyOnceWith(
            'walletsolidity/getcandelegatedmaxsize',
            { owner_address: owner, type: 0, pq_scheme: 'FN_DSA_512' },
            'post'
        );
        expectTypeOf(result.max_size).toEqualTypeOf<number>();
        expect(result.max_size).toBe(1234567);
    });

    it('maps pqScheme to pq_scheme on raw FullNode reads and preserves int64 strings', async () => {
        const { trx, full } = setup();
        const result = await trx.raw.getCanDelegatedMaxSize(owner, 'BANDWIDTH', { confirmed: false, pqScheme: 'ML_DSA_44' });
        expect(full).toHaveBeenCalledExactlyOnceWith(
            'wallet/getcandelegatedmaxsize',
            { owner_address: owner, type: 0, pq_scheme: 'ML_DSA_44', int64_as_string: true },
            'get'
        );
        expectTypeOf(result.max_size).toEqualTypeOf<string>();
        expect(result.max_size).toBe('9007199254740993');
    });

    it('omits pq_scheme for legacy calls and energy estimates', async () => {
        const { trx, solidity } = setup();
        await trx.getCanDelegatedMaxSize(owner);
        await trx.getCanDelegatedMaxSize(owner, 'ENERGY', { pqScheme: 'FN_DSA_512' });
        expect(solidity.mock.calls).toStrictEqual([
            ['walletsolidity/getcandelegatedmaxsize', { owner_address: owner, type: 0 }, 'post'],
            ['walletsolidity/getcandelegatedmaxsize', { owner_address: owner, type: 1 }, 'post'],
        ]);
    });

    it('preserves an empty response when the node omits a zero max_size', async () => {
        const { trx, full } = setup();
        full.mockResolvedValueOnce({});
        const result = await trx.getCanDelegatedMaxSize(owner, 'BANDWIDTH', { confirmed: false, pqScheme: 'FN_DSA_512' });
        expect(result).toStrictEqual({});
        expect(full).toHaveBeenCalledExactlyOnceWith(
            'wallet/getcandelegatedmaxsize',
            { owner_address: owner, type: 0, pq_scheme: 'FN_DSA_512' },
            'post'
        );
    });

    it('rejects unknown schemes before making a request', async () => {
        const { trx, solidity, full } = setup();
        for (const pqScheme of ['FN-DSA-512', 'constructor', '', null, 1]) {
            // @ts-expect-error Exercise invalid scheme values from JavaScript callers.
            await expect(trx.getCanDelegatedMaxSize(owner, 'BANDWIDTH', { pqScheme })).rejects.toThrow('Unsupported PQ scheme');
        }
        expect(full).not.toHaveBeenCalled();
        expect(solidity).not.toHaveBeenCalled();
    });
});
