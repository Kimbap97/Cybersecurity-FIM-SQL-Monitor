import os
import sqlite3
import pandas as pd
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --- CONFIGURACIÓN DE SISTEMA ---
# Se utiliza SQLite3 para asegurar persistencia de datos profesional
DB_PATH = "forensic_audit.db"
LOG_DIR = "./sensitive_logs"

class ForensicEngine:
    """Motor de persistencia y análisis SQL basado en lógica de Django"""
    def __init__(self):
        # check_same_thread=False permite que el monitor y la base de datos trabajen en paralelo
        self.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        self.create_schema()

    def create_schema(self):
        """Define la estructura de auditoría forense"""
        query = '''
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT,
            source_path TEXT,
            risk_level TEXT,
            timestamp DATETIME
        )
        '''
        self.conn.execute(query)
        self.conn.commit()

    def log_event(self, e_type, path, risk="LOW"):
        """Registra eventos usando sentencias preparadas contra SQL Injection"""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.conn.execute(
            'INSERT INTO audit_events (event_type, source_path, risk_level, timestamp) VALUES (?, ?, ?, ?)',
            (e_type, path, risk, now)
        )
        self.conn.commit()
        print(f"[{risk}] Evento registrado en SQL: {e_type} en {path}")

    def generate_report(self):
        """Analiza la DB con Pandas para generar el reporte de cumplimiento"""
        df = pd.read_sql_query("SELECT * FROM audit_events", self.conn)
        report_name = f"forensic_report_{datetime.now().strftime('%Y%m%d_%H%M')}.csv"
        df.to_csv(report_name, index=False)
        print(f"\n✅ REPORTE FORENSE GENERADO: {report_name}")

# --- MONITOR DE INTEGRIDAD (PATRÓN OBSERVER) ---
class IntegrityMonitor(FileSystemEventHandler):
    def __init__(self, engine):
        self.engine = engine

    def on_modified(self, event):
        if not event.is_directory:
            self.engine.log_event("MODIFICACIÓN", event.src_path, "MEDIUM")

    def on_deleted(self, event):
        self.engine.log_event("ELIMINACIÓN_CRÍTICA", event.src_path, "HIGH")

    def on_created(self, event):
        self.engine.log_event("CREACIÓN", event.src_path, "LOW")

# --- INICIO DEL SISTEMA DE SEGURIDAD ---
if __name__ == "__main__":
    # Asegura que la carpeta a vigilar exista
    if not os.path.exists(LOG_DIR): 
        os.makedirs(LOG_DIR)
    
    forensic_db = ForensicEngine()
    monitor_handler = IntegrityMonitor(forensic_db)
    
    observer = Observer()
    observer.schedule(monitor_handler, LOG_DIR, recursive=True)
    
    print(f"🚀 Sentinel Suite Iniciada | Python {os.sys.version[:6]} | JDK 25 LTS")
    print(f"Vigilando: {LOG_DIR}")
    print("Presiona Ctrl+C para generar el reporte final y salir.")
    
    observer.start()
    
    try:
        while True:
            pass # Mantiene el proceso activo
    except KeyboardInterrupt:
        observer.stop()
        forensic_db.generate_report() # Genera la evidencia antes de cerrar
    observer.join()