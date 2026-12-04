import re

from ansible.errors import AnsibleFilterError


PRIVILEGES = {
    "database": {"CREATE", "CONNECT", "TEMPORARY"},
    "table": {"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"},
}
IMPLICIT_ROLES = {"PUBLIC", "CURRENT_ROLE", "CURRENT_USER", "SESSION_USER"}
IDENTIFIER = r'(?:[^".]+|"[^"]+")'
TABLE_NAME = re.compile(rf"(?:(?P<schema>{IDENTIFIER})\.)?(?P<table>{IDENTIFIER})")


def postgresql_legacy_grants(users):
    grants = []
    for user in users:
        specification = user.get("priv")
        if specification is None:
            continue

        database = user.get("db")
        if not database:
            raise AnsibleFilterError("PostgreSQL user privileges require a database (db)")
        role = user["name"]
        # postgresql_privs interprets comma-separated roles and implicit role names.
        if "," in role or (role.upper() in IMPLICIT_ROLES and role != "PUBLIC"):
            raise AnsibleFilterError("postgresql_privs cannot target this role as a single named role")

        user_grants = {}
        for entry in str(specification).split("/"):
            target, separator, privilege_list = entry.partition(":")
            grant_type = "table" if separator else "database"
            requested = {value.strip().upper() for value in (privilege_list if separator else target).split(",")}
            requested.discard("")
            if "TEMP" in requested and grant_type == "database":
                requested.remove("TEMP")
                requested.add("TEMPORARY")
            allowed = PRIVILEGES[grant_type]
            if requested - allowed - {"ALL"}:
                raise AnsibleFilterError(f"Invalid PostgreSQL {grant_type} privileges")

            grant = {
                "database": database,
                "role": role,
                "type": grant_type,
                # Expand the legacy ALL so later PostgreSQL privileges (such as MAINTAIN) are never added.
                "privileges": ",".join(sorted(allowed if "ALL" in requested else requested)),
            }
            if separator:
                if role == "PUBLIC":
                    raise AnsibleFilterError("Legacy PostgreSQL PUBLIC grants only support database privileges")
                table_name = TABLE_NAME.fullmatch(target)
                if not table_name:
                    raise AnsibleFilterError("Invalid PostgreSQL table name in user privileges")
                schema = (table_name["schema"] or "public").strip('"')
                table = table_name["table"].strip('"')
                if "," in table or table == "ALL_IN_SCHEMA":
                    raise AnsibleFilterError("postgresql_privs cannot target this table as a single named table")
                grant.update(schema=schema, table=table)
            elif "," in database or '"' in database or database == "ALL_IN_SCHEMA":
                raise AnsibleFilterError("postgresql_privs cannot target this database as a single named database")

            # The legacy parser keeps the last entry for each target, including an empty privilege list.
            user_grants[grant_type, target if separator else database] = grant

        grants.extend(grant for grant in user_grants.values() if grant["privileges"])
    return grants


class FilterModule:
    def filters(self):
        return {"postgresql_legacy_grants": postgresql_legacy_grants}
