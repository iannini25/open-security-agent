# SQL injection and parameter binding

## Control objective

SQL injection is a failure to keep statement structure separate from data. Enumerate query calls, raw ORM escape hatches, reporting and export workers, and stored procedures that construct dynamic SQL. Treat data read back from a database as untrusted at a later query boundary.

## Defensive pattern

Use driver-bound values and a closed mapping for identifiers or sort directions that cannot be bound. Keep tenant predicates and database roles explicit. For Python's SQLite driver, `db.execute("SELECT name FROM users WHERE tenant_id = ? AND id = ?", (tenant_id, user_id))` binds the values separately. Other drivers use different placeholder conventions.

## Vulnerable and fixed examples

Python, with the statement built from the value and then bound:

```python
# Vulnerable: the value is pasted into the statement
user_id = request.args["id"]
row = db.execute("SELECT name FROM users WHERE id = " + user_id).fetchone()
```

```python
# Fixed: the driver sends the value apart from the statement
user_id = request.args["id"]
row = db.execute("SELECT name FROM users WHERE id = ?", (user_id,)).fetchone()
```

JavaScript, with node-postgres:

```js
// Vulnerable: the value is interpolated into the statement
const row = await pool.query(`SELECT name FROM users WHERE id = '${req.query.id}'`);
```

```js
// Fixed: the value travels as a parameter
const row = await pool.query("SELECT name FROM users WHERE id = $1", [req.query.id]);
```

## Verification

Use two synthetic tenants and ordinary inputs that include punctuation, Unicode, and empty strings. Assert the expected result and verify that the query template remains constant across values. Verify that an unsupported sort option is rejected before execution. Evidence is the bound-call location and the test result. A scanner flag on a static statement alone leaves the data-flow question unresolved.

## Primary reference

- [MITRE CWE-89](https://cwe.mitre.org/data/definitions/89.html)
