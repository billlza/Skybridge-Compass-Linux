-- The only persisted peer identifier is a digest of the exact address and signer.
-- A single row holds history and its delivery intent. Commits cannot split them.
CREATE TABLE inbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE CHECK(length(id) = 36),
    peer TEXT NOT NULL CHECK(length(peer) = 64),
    state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 5),
    attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 5),
    attempt TEXT CHECK(attempt IS NULL OR length(attempt) = 36),
    created INTEGER NOT NULL,
    due INTEGER NOT NULL,
    body BLOB NOT NULL CHECK(length(body) BETWEEN 1 AND 524288),
    CHECK((state IN (2,3)) = (attempt IS NOT NULL)),
    CHECK(state NOT IN (2,3,4) OR attempts > 0),
    CHECK(state != 0 OR attempts = 0)
);
CREATE INDEX inbox_history ON inbox(peer,seq);
CREATE INDEX inbox_work ON inbox(peer,state,due);
CREATE TABLE grants (
    peer TEXT PRIMARY KEY NOT NULL CHECK(length(peer) = 64),
    proof BLOB NOT NULL CHECK(length(proof) BETWEEN 1 AND 4096)
);
CREATE TABLE changes (revision INTEGER NOT NULL);
INSERT INTO changes VALUES(0);

-- Compact terminal history only. Refuse an insertion that would discard pending work.
CREATE TRIGGER inbox_inserted AFTER INSERT ON inbox BEGIN
    SELECT CASE WHEN NEW.state IN (1,2) AND (
        (SELECT count(*) FROM inbox WHERE state IN (1,2)) > 1000 OR
        (SELECT count(*) FROM inbox WHERE peer=NEW.peer AND state IN (1,2)) > 100
    ) THEN RAISE(ABORT, 'queue_full') END;
    DELETE FROM inbox WHERE seq IN (
        SELECT seq FROM inbox WHERE peer=NEW.peer AND seq!=NEW.seq AND state NOT IN (1,2)
        ORDER BY seq LIMIT max(0, (SELECT count(*) FROM inbox WHERE peer=NEW.peer)-500)
    );
    DELETE FROM inbox WHERE peer IN (
        SELECT peer FROM inbox WHERE peer!=NEW.peer GROUP BY peer HAVING sum(state IN (1,2))=0
        ORDER BY max(seq) LIMIT max(0,(SELECT count(DISTINCT peer) FROM inbox)-128)
    );
    DELETE FROM inbox WHERE seq IN (
        SELECT seq FROM inbox WHERE seq!=NEW.seq AND state NOT IN (1,2)
        ORDER BY seq LIMIT max(0,(SELECT count(*) FROM inbox)-20000)
    );
    SELECT CASE WHEN (SELECT count(*) FROM inbox WHERE peer=NEW.peer)>500
        OR (SELECT count(DISTINCT peer) FROM inbox)>128
        OR (SELECT count(*) FROM inbox)>20000 THEN RAISE(ABORT, 'history_full') END;
    UPDATE changes SET revision=revision+1;
END;
CREATE TRIGGER inbox_changed AFTER UPDATE ON inbox BEGIN
    UPDATE changes SET revision=revision+1;
END;
PRAGMA application_id = 1396855879;
PRAGMA user_version = 1;
