function findRecord(db, req) {
  const query = `
    SELECT * FROM records
    WHERE id = ${req.query.id}
  `;
  return db.query(query);
}
