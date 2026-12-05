
CREATE TABLE IF NOT EXISTS shared_clock_millis(singleton INTEGER PRIMARY KEY CHECK(singleton=1),millis INTEGER NOT NULL CHECK(millis>=0));
CREATE TRIGGER IF NOT EXISTS shared_clock_millis_no_regression BEFORE UPDATE OF millis ON shared_clock_millis WHEN NEW.millis<OLD.millis BEGIN SELECT RAISE(ABORT,'retain millisecond clock high water'); END;
CREATE TRIGGER IF NOT EXISTS shared_clock_millis_no_delete BEFORE DELETE ON shared_clock_millis BEGIN SELECT RAISE(ABORT,'retain millisecond clock high water'); END;
