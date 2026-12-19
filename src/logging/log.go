package logging

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type TypeOfLog int

const (
	NormalLog     TypeOfLog = 0
	ErrorLog      TypeOfLog = 1
	EvaluationLog TypeOfLog = 2
	BreakdownLog  TypeOfLog = 4
)

var logFileSuffix = map[TypeOfLog]string{
	NormalLog:     "Normal",
	ErrorLog:      "Error",
	EvaluationLog: "Eva",
	BreakdownLog:  "Breakdown",
}

type Logger struct {
	mu       sync.Mutex
	nodeID   string
	homeDir  string
	logOpt   int
	disabled bool
	files    map[TypeOfLog]*os.File
	loggers  map[TypeOfLog]*log.Logger
}

func NewLogger(nodeID string, homeDir string, logOpt int) *Logger {
	return &Logger{
		nodeID:  nodeID,
		homeDir: homeDir,
		logOpt:  logOpt,
		files:   make(map[TypeOfLog]*os.File),
		loggers: make(map[TypeOfLog]*log.Logger),
	}
}

func NewDiscardLogger() *Logger {
	return &Logger{disabled: true}
}

func (l *Logger) Configure(nodeID string, homeDir string, logOpt int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nodeID = nodeID
	if homeDir != "" {
		l.homeDir = homeDir
	}
	l.logOpt = logOpt
}

func (l *Logger) Print(verbose bool, logType TypeOfLog, msg string) {
	if l == nil || l.disabled || !verbose {
		return
	}
	suffix, ok := logFileSuffix[logType]
	if !ok {
		suffix = "Normal"
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.homeDir == "" {
		if wd, err := os.Getwd(); err == nil {
			l.homeDir = wd
		}
	}
	dir := filepath.Join(l.homeDir, "var", "log", l.nodeID)
	fileName := fmt.Sprintf("%s_%s.log", time.Now().Format("20060102"), suffix)
	fullPath := filepath.Join(dir, fileName)

	if l.logOpt == 1 {
		if err := os.MkdirAll(dir, 0755); err != nil {
			log.Printf("[WriteLog Error] create log dir %s error: %v", dir, err)
			return
		}
		f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Printf("[WriteLog Error] open log file %s error: %v", fullPath, err)
			return
		}
		defer f.Close()
		log.New(f, "", log.LstdFlags).Println(msg)
		return
	}

	lg, exists := l.loggers[logType]
	if !exists {
		if err := os.MkdirAll(dir, 0755); err != nil {
			log.Printf("[WriteLog Error] create log dir %s error: %v", dir, err)
			return
		}
		f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Printf("[WriteLog Error] open log file %s error: %v", fullPath, err)
			return
		}
		l.files[logType] = f
		lg = log.New(f, "", log.LstdFlags)
		l.loggers[logType] = lg
	}
	lg.Println(msg)
}

func (l *Logger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, f := range l.files {
		_ = f.Close()
		delete(l.files, k)
		delete(l.loggers, k)
	}
}

var defaultLogger = NewLogger("0", "", 0)

func ConfigureDefault(nodeID string, homeDir string, logOpt int) {
	defaultLogger.Configure(nodeID, homeDir, logOpt)
}

func PrintLog(verbose bool, logType TypeOfLog, msg string) {
	defaultLogger.Print(verbose, logType, msg)
}
