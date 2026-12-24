// Safe test fixture: parameterised query and escaped output.
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

async function findUser(db, name) {
  return db.query("SELECT * FROM users WHERE name = $1", [name]);
}

module.exports = { escapeHtml, findUser };
