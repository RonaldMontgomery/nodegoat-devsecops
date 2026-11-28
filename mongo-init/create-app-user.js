/* global db, print -- mongosh globals: this file runs inside mongosh, not Node.js */
// Runs once, when MongoDB initialises an empty data directory (official image's
// /docker-entrypoint-initdb.d). Creates the application's own account, limited to
// readWrite on the application database (threat T5: least privilege).
// The root account (MONGO_INITDB_ROOT_*) exists only for administration.
const dbName = process.env.MONGO_INITDB_DATABASE || "nodegoat";
const user = process.env.MONGO_APP_USERNAME;
const pwd = process.env.MONGO_APP_PASSWORD;
if (!user || !pwd) {
    throw new Error("MONGO_APP_USERNAME and MONGO_APP_PASSWORD must be set");
}
db.getSiblingDB(dbName).createUser({
    user,
    pwd,
    roles: [{ role: "readWrite", db: dbName }]
});
print(`created user ${user} with readWrite on ${dbName} only`);
