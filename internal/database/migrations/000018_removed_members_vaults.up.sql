-- Removing a member used to leave them as owner of the team vaults they had
-- created, and owners always have access. Hand those vaults to someone in the
-- team who can open them: its owner, else an admin, else the oldest member.
-- Vaults nobody else has a key for stay as they are.
UPDATE vaults v SET owner_id = heir.user_id
  FROM (SELECT DISTINCT ON (vk.vault_id) vk.vault_id, tm.team_id, tm.user_id
          FROM vault_keys vk
          JOIN vaults o ON o.id = vk.vault_id
          JOIN team_members tm ON tm.user_id = vk.user_id AND tm.team_id = o.team_id
          JOIN teams t ON t.id = tm.team_id
         ORDER BY vk.vault_id, (tm.user_id = t.owner_id) DESC, (tm.role = 'admin') DESC, tm.joined_at) heir
 WHERE heir.vault_id = v.id
   AND NOT EXISTS (SELECT 1 FROM team_members tm WHERE tm.team_id = v.team_id AND tm.user_id = v.owner_id);
