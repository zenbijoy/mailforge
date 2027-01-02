import { Context } from 'hono';
import { createAddressToken } from '../address_auth';

import { isAddressCountLimitReached } from "../utils"
import { unbindTelegramByAddress } from '../telegram_api/common';
import i18n from '../i18n';
import { updateAddressUpdatedAt, commonGetUserRole, handleListQuery, hideObjectFields } from '../common';
import { isAddressExpired } from '../utils/address_expiry';
import { shouldKeepTransferHistory } from '../utils/address_policy';

export const getBindedAddressById = async (
    c: Context<HonoCustomType>,
    user_id: number | string,
    address_id: number | string
): Promise<string | null> => {
    if (!user_id || !address_id) {
        return null;
    }
    const address = await c.env.DB.prepare(
        `SELECT a.* FROM users_address ua`
        + ` JOIN address a ON a.id = ua.address_id`
        + ` WHERE ua.user_id = ? AND ua.address_id = ?`
    ).bind(user_id, address_id).first<{ name: string; expires_at?: string | null }>();
    if (!address) return null;
    if (isAddressExpired(c, address.expires_at)) return null;
    return address.name;
}

const UserBindAddressModule = {
    bind: async (c: Context<HonoCustomType>) => {
        const { user_id } = c.get("userPayload");
        const { address_id } = c.get("jwtPayload");
        return await UserBindAddressModule.bindByID(c, user_id, address_id)
    },
    bindByID: async (
        c: Context<HonoCustomType>,
        user_id: number | string, address_id: number | string
    ) => {
        const msgs = i18n.getMessagesbyContext(c);
        if (!address_id || !user_id) {
            return c.text(msgs.NoAddressOrUserTokenMsg, 400)
        }
        // check if address exists
        const addressRow = await c.env.DB.prepare(
            `SELECT * FROM address where id = ?`
        ).bind(address_id).first<{ id: number; expires_at?: string | null }>();
        if (!addressRow) {
            return c.text(msgs.AddressNotFoundMsg, 400)
        }
        if (isAddressExpired(c, addressRow.expires_at)) {
            return c.text(msgs.AddressNotFoundMsg, 400)
        }
        // check if user exists
        const db_user_id = await c.env.DB.prepare(
            `SELECT id FROM users where id = ?`
        ).bind(user_id).first("id");
        if (!db_user_id) {
            return c.text(msgs.UserNotFoundMsg, 400)
        }
        // check if binded
        const db_user_address_id = await c.env.DB.prepare(
            `SELECT user_id FROM users_address where user_id = ? and address_id = ?`
        ).bind(user_id, address_id).first("user_id");
        if (db_user_address_id) return c.json({ success: true })
        // check if binded address count
        const userRole = c.get("userRolePayload");
        if (await isAddressCountLimitReached(c, user_id, userRole)) {
            return c.text(msgs.MaxAddressCountReachedMsg, 400)
        }
        // bind
        try {
            const { success } = await c.env.DB.prepare(
                `INSERT INTO users_address (user_id, address_id) VALUES (?, ?)`
            ).bind(user_id, address_id).run();
            if (!success) {
                return c.text(msgs.OperationFailedMsg, 500)
            }
        } catch (e) {
            const error = e as Error;
            if (error.message && error.message.includes("UNIQUE")) {
                return c.text(msgs.AddressAlreadyBindedMsg, 400)
            }
            return c.text(msgs.OperationFailedMsg, 500)
        }
        return c.json({ success: true })
    },
    unbind: async (c: Context<HonoCustomType>) => {
        const msgs = i18n.getMessagesbyContext(c);
        const { user_id } = c.get("userPayload");
        const { address_id } = await c.req.json();
        if (!address_id || !user_id) {
            return c.text(msgs.InvalidAddressOrUserTokenMsg, 400)
        }
        // check if address exists
        const db_address_id = await c.env.DB.prepare(
            `SELECT id FROM address where id = ?`
        ).bind(address_id).first("id");
        if (!db_address_id) {
            return c.text(msgs.AddressNotFoundMsg, 400)
        }
        // check if user exists
        const db_user_id = await c.env.DB.prepare(
            `SELECT id FROM users where id = ?`
        ).bind(user_id).first("id");
        if (!db_user_id) {
            return c.text(msgs.UserNotFoundMsg, 400)
        }
        // unbind
        try {
            const { success } = await c.env.DB.prepare(
                `DELETE FROM users_address where user_id = ? and address_id = ?`
            ).bind(user_id, address_id).run();
            if (!success) {
                return c.text(msgs.OperationFailedMsg, 500)
            }
        } catch (e) {
            return c.text(msgs.OperationFailedMsg, 500)
        }
        return c.json({ success: true })
    },
    getBindedAddresses: async (c: Context<HonoCustomType>) => {
        const { user_id } = c.get("userPayload");
        const { limit, offset, query } = c.req.query();
        const params = [String(user_id)];
        const addressQuery = query?.trim();
        if (addressQuery && (addressQuery.length > 100 || /[%_]/.test(addressQuery))) {
            return c.text(i18n.getMessagesbyContext(c).InvalidInputMsg, 400);
        }
        if (addressQuery) {
            params.push(addressQuery);
        }
        const fromQuery = ` FROM address a`
            + ` JOIN users_address ua ON ua.address_id = a.id`
            + ` WHERE ua.user_id = ?`
            + (addressQuery ? ` AND instr(lower(a.name), lower(?)) > 0` : ``);
        return await handleListQuery(
            c,
            `SELECT a.*,`
                + ` (SELECT COUNT(*) FROM raw_mails WHERE address = a.name) AS mail_count,`
                + ` (SELECT COUNT(*) FROM sendbox WHERE address = a.name) AS send_count`
                + fromQuery,
            `SELECT COUNT(*) AS count${fromQuery}`,
            params,
            limit ?? 20,
            offset ?? 0,
            'a.id DESC',
            ['password'],
        );
    },
    getBindedAddressesById: async (
        c: Context<HonoCustomType>, user_id: number | string
    ): Promise<{
        id: number;
        name: string;
        mail_count: number;
        send_count: number;
        created_at: string;
        updated_at: string;
    }[]> => {
        const msgs = i18n.getMessagesbyContext(c);
        if (!user_id) {
            throw new Error(msgs.UserNotFoundMsg);
        }
        // select binded address
        const { results } = await c.env.DB.prepare(
            `SELECT a.*,`
            + ` (SELECT COUNT(*) FROM raw_mails WHERE address = a.name) AS mail_count,`
            + ` (SELECT COUNT(*) FROM sendbox WHERE address = a.name) AS send_count`
            + ` FROM address a `
            + ` JOIN users_address ua `
            + ` ON ua.address_id = a.id `
            + ` WHERE ua.user_id = ?`
            + ` ORDER BY a.id DESC`
        ).bind(user_id).all<{
            id: number;
            name: string;
            mail_count: number;
            send_count: number;
            created_at: string;
            updated_at: string;
        }>();
        return (results || []).map((row) => hideObjectFields(row, ['password']));
    },
    getBindedAddressJwt: async (c: Context<HonoCustomType>) => {
        const msgs = i18n.getMessagesbyContext(c);
        const { address_id } = c.req.param();
        // check binded
        const { user_id } = c.get("userPayload");
        if (!address_id || !user_id) {
            return c.text(msgs.InvalidAddressOrUserTokenMsg, 400)
        }
        const name = await getBindedAddressById(c, user_id, address_id);
        if (!name) {
            return c.text(msgs.AddressNotBindedMsg, 400)
        }
        const jwt = await createAddressToken(c, name, Number(address_id));
        return c.json({
            jwt: jwt
        })
    },
    transferAddress: async (c: Context<HonoCustomType>) => {
        const msgs = i18n.getMessagesbyContext(c);
        const { user_id } = c.get("userPayload");
        const { address_id, target_user_email } = await c.req.json();
        // check if address exists
        const addressRow = await c.env.DB.prepare(
            `SELECT * FROM address where id = ?`
        ).bind(address_id).first<{ name: string; expires_at?: string | null }>();
        const address = addressRow?.name;
        const expiresAt = addressRow?.expires_at ?? null;
        if (!address) {
            return c.text(msgs.AddressNotFoundMsg, 400)
        }
        if (isAddressExpired(c, expiresAt)) {
            return c.text(msgs.AddressNotFoundMsg, 400)
        }
        // check if user exists
        const db_user_id = await c.env.DB.prepare(
            `SELECT id FROM users where id = ?`
        ).bind(user_id).first("id");
        if (!db_user_id) {
            return c.text(msgs.UserNotFoundMsg, 400)
        }
        // check if target user exists
        const target_user_id = await c.env.DB.prepare(
            `SELECT id FROM users where user_email = ?`
        ).bind(target_user_email).first<number>("id");
        if (!target_user_id) {
            return c.text(msgs.TargetUserNotFoundMsg, 400)
        }
        // check target user binded address count
        const userRoleObj = await commonGetUserRole(c, target_user_id);
        if (await isAddressCountLimitReached(c, target_user_id, userRoleObj?.role)) {
            return c.text(msgs.MaxAddressCountReachedMsg, 400)
        }
        // check if binded
        const db_user_address_id = await c.env.DB.prepare(
            `SELECT user_id FROM users_address where user_id = ? and address_id = ?`
        ).bind(user_id, address_id).first("user_id");
        if (!db_user_address_id) return c.text(msgs.AddressNotBindedMsg, 400)
        // unbind telegram address
        await unbindTelegramByAddress(c, address);
        // Atomic transfer in one D1 batch (transaction): the old sequence
        // deleted the address row with no tombstone and recreated it in
        // separate statements, so a failure in between left the name
        // unowned and re-claimable by anyone. Recreating the row (new id,
        // password cleared) also revokes the previous owner's address JWT.
        // The address delete is guarded on no binding remaining, and the
        // final bind insert fails (rolling everything back) if the name
        // was not actually freed.
        // History is keyed by address name and transfers with it by
        // default (pre-existing semantics, owner decision pending).
        // TRANSFER_ADDRESS_KEEP_HISTORY=false wipes it in the same batch.
        const keepHistory = shouldKeepTransferHistory(
            (c.env as Record<string, unknown>).TRANSFER_ADDRESS_KEEP_HISTORY);
        try {
            const results = await c.env.DB.batch([
                ...(keepHistory ? [] : [
                    c.env.DB.prepare(`DELETE FROM raw_mails WHERE address = ?`).bind(address),
                    c.env.DB.prepare(`DELETE FROM sendbox WHERE address = ?`).bind(address),
                    c.env.DB.prepare(`DELETE FROM auto_reply_mails WHERE address = ?`).bind(address),
                ]),
                c.env.DB.prepare(
                    `DELETE FROM users_address WHERE user_id = ? AND address_id = ?`
                ).bind(user_id, address_id),
                c.env.DB.prepare(
                    `DELETE FROM address WHERE id = ? AND name = ? `
                    + `AND NOT EXISTS (SELECT 1 FROM users_address WHERE address_id = ?)`
                ).bind(address_id, address, address_id),
                expiresAt === null
                    ? c.env.DB.prepare(
                        `INSERT INTO address(name) SELECT ? `
                        + `WHERE NOT EXISTS (SELECT 1 FROM address WHERE name = ?)`
                    ).bind(address, address)
                    : c.env.DB.prepare(
                        `INSERT INTO address(name, expires_at) SELECT ?, ? `
                        + `WHERE NOT EXISTS (SELECT 1 FROM address WHERE name = ?)`
                    ).bind(address, expiresAt, address),
                c.env.DB.prepare(
                    `INSERT INTO users_address (user_id, address_id) `
                    + `SELECT ?, id FROM address WHERE name = ?`
                ).bind(target_user_id, address),
            ]);
            const changes = results.map((result) => result.meta?.changes ?? 0);
            // History wipes may change any number of rows; the four
            // transfer statements after them must each change exactly 1.
            const transferChanges = keepHistory ? changes : changes.slice(3);
            if (!results.every((result) => result.success)
                || transferChanges.length !== 4
                || transferChanges.some((count) => count !== 1)) {
                return c.text(msgs.OperationFailedMsg, 500)
            }
        } catch (e) {
            const error = e as Error;
            if (error.message && error.message.includes("UNIQUE")) {
                return c.text(msgs.AddressAlreadyBindedMsg, 400)
            }
            return c.text(msgs.OperationFailedMsg, 500)
        }
        await updateAddressUpdatedAt(c, address);
        return c.json({ success: true })
    }
}

export default UserBindAddressModule;
