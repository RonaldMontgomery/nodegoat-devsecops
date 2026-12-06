/* global db, print -- mongosh globals: this file runs inside mongosh, not Node.js */
// Runs once, when MongoDB initialises an empty data directory (official image's
// /docker-entrypoint-initdb.d). Creates the application's own account, limited to
// readWrite on the application database (threat T5: least privilege).
// The root account (MONGO_INITDB_ROOT_*) exists only for administration.
const dbName = process.env.MONGO_INITDB_DATABASE || "nodegoat";
// Each value comes from the variable or, in Kubernetes, from the file named by
// <NAME>_FILE (the Secret mounted as files; Checkov CKV_K8S_35).
const fromEnvOrFile = (name) => {
    const file = process.env[`${name}_FILE`];
    return file ? require("fs").readFileSync(file, "utf8").replace(/\r?\n$/, "") : process.env[name];
};
const user = fromEnvOrFile("MONGO_APP_USERNAME");
const pwd = fromEnvOrFile("MONGO_APP_PASSWORD");
if (!user || !pwd) {
    throw new Error("MONGO_APP_USERNAME and MONGO_APP_PASSWORD must be set");
}
db.getSiblingDB(dbName).createUser({
    user,
    pwd,
    roles: [{ role: "readWrite", db: dbName }]
});
print(`created user ${user} with readWrite on ${dbName} only`);
