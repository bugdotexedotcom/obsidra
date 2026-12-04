package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

// TestFindingCasesConsolidateSameIssue: findings with the same class and title
// land in one case (primary + duplicates), while a different title stays its own.
func TestFindingCasesConsolidateSameIssue(t *testing.T) {
	d := reviewDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("cases", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := d.AddFinding(task.ID, 0, "idor", "Read another user's invoice", "high", "s1", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.AddFinding(task.ID, 0, "IDOR", "  read another user's   invoice ", "high", "s2", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	cases, err := d.ListFindingCases(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 1 {
		t.Fatalf("cases = %+v, want one consolidated case", cases)
	}
	if len(cases[0].Members) != 2 {
		t.Fatalf("members = %+v, want both findings", cases[0].Members)
	}
	if cases[0].Members[0].FindingID != first || cases[0].Members[0].Role != "primary" {
		t.Fatalf("primary = %+v, want finding %d", cases[0].Members[0], first)
	}
	if cases[0].Members[1].FindingID != second || cases[0].Members[1].Role != "duplicate" {
		t.Fatalf("duplicate = %+v, want finding %d", cases[0].Members[1], second)
	}

	other, err := d.AddFinding(task.ID, 0, "idor", "Different endpoint exposes invoices", "high", "s3", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	cases, err = d.ListFindingCases(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 2 || cases[1].Members[0].FindingID != other {
		t.Fatalf("cases after a different title = %+v", cases)
	}
	// A finding detached from its task (task deleted) has no case to join.
	if _, _, err := d.LinkFindingCase(ctx, 999999); err != nil {
		t.Fatalf("unknown finding = %v", err)
	}
}

type fakeCaseDriver struct {
	mu          sync.Mutex
	failInsert  bool
	committed   bool
	rolledBack  bool
	execQueries []string
}

func (d *fakeCaseDriver) Open(string) (driver.Conn, error) { return &fakeCaseConn{drv: d}, nil }

type fakeCaseConn struct{ drv *fakeCaseDriver }

func (c *fakeCaseConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *fakeCaseConn) Close() error                        { return nil }
func (c *fakeCaseConn) Begin() (driver.Tx, error)           { return &fakeCaseTx{drv: c.drv}, nil }
func (c *fakeCaseConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &fakeCaseTx{drv: c.drv}, nil
}

func (c *fakeCaseConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.Contains(query, "FROM findings WHERE id="):
		return &fakeCaseRows{cols: []string{"task_id", "vulnclass", "name"}, data: [][]driver.Value{{int64(7), "idor", "invoice leak"}}}, nil
	case strings.Contains(query, "INSERT INTO finding_cases"):
		return &fakeCaseRows{cols: []string{"id"}, data: [][]driver.Value{{int64(99)}}}, nil
	default:
		return &fakeCaseRows{}, nil
	}
}

func (c *fakeCaseConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.drv.mu.Lock()
	c.drv.execQueries = append(c.drv.execQueries, query)
	failInsert := c.drv.failInsert
	c.drv.mu.Unlock()
	if failInsert && strings.Contains(query, "INSERT INTO finding_case_members") && strings.Contains(query, "'duplicate'") {
		return nil, errors.New("simulated duplicate insert failure")
	}
	return driver.RowsAffected(1), nil
}

type fakeCaseTx struct{ drv *fakeCaseDriver }

func (tx *fakeCaseTx) Commit() error {
	tx.drv.mu.Lock()
	tx.drv.committed = true
	tx.drv.mu.Unlock()
	return nil
}

func (tx *fakeCaseTx) Rollback() error {
	tx.drv.mu.Lock()
	tx.drv.rolledBack = true
	tx.drv.mu.Unlock()
	return nil
}

type fakeCaseRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeCaseRows) Columns() []string { return r.cols }
func (r *fakeCaseRows) Close() error      { return nil }
func (r *fakeCaseRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

var (
	fakeCaseDriverOnce sync.Once
	fakeCaseDriverInst = &fakeCaseDriver{}
)

func TestAttachDuplicateCaseRollsBackOnInsertFailure(t *testing.T) {
	fakeCaseDriverOnce.Do(func() {
		sql.Register("db_fake_case_driver", fakeCaseDriverInst)
	})
	fakeCaseDriverInst.mu.Lock()
	fakeCaseDriverInst.failInsert = true
	fakeCaseDriverInst.committed = false
	fakeCaseDriverInst.rolledBack = false
	fakeCaseDriverInst.execQueries = nil
	fakeCaseDriverInst.mu.Unlock()

	sqlDB, err := sql.Open("db_fake_case_driver", "")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	d := &DB{DB: sqlDB}
	err = d.attachDuplicateCase(context.Background(), 202, 101)
	if err == nil || !strings.Contains(err.Error(), "simulated duplicate insert failure") {
		t.Fatalf("attachDuplicateCase err = %v, want simulated duplicate insert failure", err)
	}
	fakeCaseDriverInst.mu.Lock()
	committed, rolledBack := fakeCaseDriverInst.committed, fakeCaseDriverInst.rolledBack
	fakeCaseDriverInst.mu.Unlock()
	if committed {
		t.Fatal("transaction committed despite INSERT INTO finding_case_members failure")
	}
	if !rolledBack {
		t.Fatal("transaction did not roll back DELETE after INSERT INTO finding_case_members failure")
	}
}
