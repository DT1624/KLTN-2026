import { queryOne } from "../db/pool.js";
import { OFFLINE } from "../chain/offline.js";
import { getRootAdmin, isActiveAdmin, isActiveIssuer } from "../chain/registry.js";
import { normalizeAddress } from "../chain/client.js";
import { logger } from "../utils/logger.js";
import type { EntityRow, Role } from "../types/index.js";

/**
 * Vai trò hiệu lực (DESIGN_ROLE_UNIFY S2). Offline: vai trò trong CSDL. Online:
 * root (get_root_admin) > admin > issuer > holder theo chuỗi; khác CSDL thì ghi đệm.
 * Chuỗi lỗi: giữ vai trò CSDL, không nâng, không ghi.
 */
export async function resolveRole(entity: EntityRow): Promise<EntityRow> {
  if (OFFLINE) return entity;
  let role: Role;
  try {
    const root = await getRootAdmin();
    if (root && normalizeAddress(root) === normalizeAddress(entity.address)) role = "root";
    else if (await isActiveAdmin(entity.address)) role = "admin";
    else if (await isActiveIssuer(entity.address)) role = "issuer";
    else role = "holder";
  } catch (e) {
    logger.warn(
      { fn: "resolveRole", address: entity.address, err: e instanceof Error ? e.message : String(e) },
      "Chuỗi lỗi lúc xác định vai trò, giữ vai trò trong CSDL",
    );
    return entity;
  }
  if (role === entity.role) return entity;
  const row = await queryOne<EntityRow>(
    "UPDATE entities SET role = $1 WHERE address = $2 RETURNING *",
    [role, entity.address],
  );
  return row ?? { ...entity, role };
}
