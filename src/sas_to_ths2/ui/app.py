from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QObject, QRunnable, QSortFilterProxyModel, Qt, QThreadPool, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QFormLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QSplitter,
    QTableView, QVBoxLayout, QWidget,
)

from sas_to_ths2.analysis import analyze_description, scan_sas_maps
from sas_to_ths2.domain.models import AnalysisResult, Role, Scheme, STATUS_RU, Status
from sas_to_ths2.export import export_result
from sas_to_ths2.network import probe_source
from sas_to_ths2.security import mask_url
from sas_to_ths2.ui import strings


class WorkerSignals(QObject):
    done = Signal(object)
    failed = Signal(str)


class Worker(QRunnable):
    def __init__(self, function, *args, **kwargs):
        super().__init__()
        self.function, self.args, self.kwargs = function, args, kwargs
        self.signals = WorkerSignals()
        self.cancelled = False

    def run(self):
        try:
            value = self.function(*self.args, **self.kwargs)
            if not self.cancelled:
                self.signals.done.emit(value)
        except Exception as exc:  # GUI boundary
            self.signals.failed.emit(str(exc))


class ResultTableModel(QAbstractTableModel):
    columns = ("Название", "Группа SAS", "Роль", "Тип", "HTTPS", "Лицензия", "Статус")

    def __init__(self):
        super().__init__()
        self.results: list[AnalysisResult] = []

    def set_results(self, results: list[AnalysisResult]):
        self.beginResetModel(); self.results = results; self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.results)

    def columnCount(self, parent=QModelIndex()):
        return len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        return self.columns[section] if role == Qt.DisplayRole and orientation == Qt.Horizontal else None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or role not in {Qt.DisplayRole, Qt.UserRole}:
            return None
        result = self.results[index.row()]
        if role == Qt.UserRole:
            return result.status.value
        source = result.source
        values = (
            source.name if source else result.path.name,
            source.group if source else "",
            "Подложка" if source and source.role == Role.BASE else "Наложение",
            source.scheme.value if source else "—",
            "Да" if source and source.url_template.lower().startswith("https://") else "Нет",
            source.attribution if source else "",
            STATUS_RU[result.status],
        )
        return values[index.column()]


class ResultFilter(QSortFilterProxyModel):
    def __init__(self):
        super().__init__(); self.query = ""; self.status = "all"; self.role = "all"

    def filterAcceptsRow(self, row, parent):
        model: ResultTableModel = self.sourceModel()
        result = model.results[row]
        text = " ".join(str(model.data(model.index(row, col)) or "") for col in range(model.columnCount())).lower()
        role = result.source.role.value if result.source else ""
        return ((not self.query or self.query in text) and
                (self.status == "all" or result.status.value == self.status) and
                (self.role == "all" or role == self.role))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(strings.APP_TITLE); self.resize(1250, 760)
        self.pool = QThreadPool.globalInstance(); self.output_folder: Path | None = None
        self.active_worker: Worker | None = None
        self.model = ResultTableModel(); self.proxy = ResultFilter(); self.proxy.setSourceModel(self.model)
        self._build_ui()

    def _build_ui(self):
        root = QWidget(); layout = QVBoxLayout(root)
        buttons = QHBoxLayout()
        for title, callback in ((strings.SELECT_MAP, self.select_map), (strings.SELECT_ROOT, self.select_root)):
            button = QPushButton(title); button.clicked.connect(callback); buttons.addWidget(button)
        self.search = QLineEdit(); self.search.setPlaceholderText("Поиск")
        self.search.textChanged.connect(self._filter)
        self.status_filter = QComboBox(); self.status_filter.addItem("Все статусы", "all")
        for status in Status: self.status_filter.addItem(STATUS_RU[status], status.value)
        self.status_filter.currentIndexChanged.connect(self._filter)
        self.role_filter = QComboBox(); self.role_filter.addItem("Все роли", "all"); self.role_filter.addItem("Подложки", "BASE"); self.role_filter.addItem("Наложения", "OVERLAY")
        self.role_filter.currentIndexChanged.connect(self._filter)
        buttons.addWidget(self.search, 1); buttons.addWidget(self.status_filter); buttons.addWidget(self.role_filter)
        layout.addLayout(buttons)
        progress_row = QHBoxLayout(); self.progress = QProgressBar(); self.progress.setRange(0, 0); self.progress.hide()
        self.cancel_button = QPushButton("Отменить"); self.cancel_button.clicked.connect(self.cancel_work); self.cancel_button.hide()
        progress_row.addWidget(self.progress, 1); progress_row.addWidget(self.cancel_button); layout.addLayout(progress_row)
        splitter = QSplitter()
        self.table = QTableView(); self.table.setModel(self.proxy); self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.setSelectionMode(QTableView.ExtendedSelection); self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True); self.table.selectionModel().selectionChanged.connect(self.show_details)
        splitter.addWidget(self.table)
        detail = QWidget(); form = QFormLayout(detail)
        self.name = QLineEdit(); self.url = QLineEdit(); self.scheme = QComboBox(); self.scheme.addItems(["XYZ", "TMS"])
        self.min_zoom = QSpinBox(); self.min_zoom.setRange(0, 24); self.max_zoom = QSpinBox(); self.max_zoom.setRange(0, 24)
        self.role = QComboBox(); self.role.addItem("Подложка", "BASE"); self.role.addItem("Накладываемый слой", "OVERLAY")
        self.subdomains = QLineEdit(); self.attribution = QLineEdit(); self.headers = QPlainTextEdit(); self.headers.setMaximumHeight(95)
        self.opacity = QSpinBox(); self.opacity.setRange(0, 100); self.opacity.setSuffix(" %")
        self.issues = QPlainTextEdit(); self.issues.setReadOnly(True)
        for label, control in (("Название", self.name), ("URL-шаблон", self.url), ("Схема", self.scheme), ("Мин. масштаб", self.min_zoom),
                               ("Макс. масштаб", self.max_zoom), ("Роль", self.role), ("Поддомены", self.subdomains),
                               ("Правообладатель", self.attribution), ("HTTP-заголовки", self.headers), ("Прозрачность", self.opacity), ("Диагностика", self.issues)):
            form.addRow(label, control)
        splitter.addWidget(detail); splitter.setSizes([760, 490]); layout.addWidget(splitter, 1)
        actions = QHBoxLayout()
        for title, callback in ((strings.PROBE, self.probe), (strings.EXPORT_SELECTED, self.export_selected), (strings.OPEN_OUTPUT, self.open_output), (strings.COPY_REPORT, self.copy_report)):
            button = QPushButton(title); button.clicked.connect(callback); actions.addWidget(button)
        layout.addLayout(actions); self.setCentralWidget(root)

    def _filter(self):
        self.proxy.query = self.search.text().strip().lower(); self.proxy.status = self.status_filter.currentData(); self.proxy.role = self.role_filter.currentData(); self.proxy.invalidateFilter()

    def _set_results(self, results):
        normalized = results if isinstance(results, list) else [results]
        self.model.set_results(normalized)
        for result in normalized:
            logging.info("path=%s status=%s codes=%s", result.path, result.status.value, ",".join(issue.code for issue in result.issues))

    def _run(self, function, callback, *args):
        self.progress.show(); self.cancel_button.setEnabled(True); self.cancel_button.show(); worker = Worker(function, *args); self.active_worker = worker
        worker.signals.done.connect(lambda value: (self._work_finished(), callback(value)))
        worker.signals.failed.connect(lambda error: (self._work_finished(), QMessageBox.critical(self, "Ошибка", error))); self.pool.start(worker)

    def _work_finished(self):
        self.progress.hide(); self.cancel_button.hide(); self.active_worker = None

    def cancel_work(self):
        if self.active_worker:
            self.active_worker.cancelled = True
            self.cancel_button.setEnabled(False)
            self.progress.hide()
            self.cancel_button.hide()
            self.active_worker = None

    def select_map(self):
        path = QFileDialog.getExistingDirectory(self, strings.SELECT_MAP)
        if path: self._run(analyze_description, self._set_results, path)

    def select_root(self):
        path = QFileDialog.getExistingDirectory(self, strings.SELECT_ROOT)
        if path:
            self.progress.show(); self.cancel_button.setEnabled(True); self.cancel_button.show()
            worker = Worker(lambda: scan_sas_maps(path, should_cancel=lambda: worker.cancelled)); self.active_worker = worker
            worker.signals.done.connect(lambda value: (self._work_finished(), self._set_results(value)))
            worker.signals.failed.connect(lambda error: (self._work_finished(), QMessageBox.critical(self, "Ошибка", error)))
            self.pool.start(worker)

    def _selected_source_rows(self):
        return sorted({self.proxy.mapToSource(index).row() for index in self.table.selectionModel().selectedRows()})

    def show_details(self):
        rows = self._selected_source_rows()
        if not rows: return
        result = self.model.results[rows[0]]; source = result.source
        if not source: self.issues.setPlainText("\n".join(issue.message for issue in result.issues)); return
        self.name.setText(source.name); self.url.setText(source.url_template); self.scheme.setCurrentText(source.scheme.value)
        self.min_zoom.setValue(source.min_zoom); self.max_zoom.setValue(source.max_zoom); self.role.setCurrentIndex(0 if source.role == Role.BASE else 1)
        self.subdomains.setText(", ".join(source.subdomains)); self.attribution.setText(source.attribution)
        self.headers.setPlainText("\n".join(f"{key}: {value}" for key, value in source.headers.items())); self.opacity.setValue(round(source.opacity * 100))
        self.issues.setPlainText("\n".join(f"[{issue.code}] {issue.message}" for issue in result.issues) or "Ошибок и предупреждений нет")

    def _edited(self, result):
        if result.source is None: return result
        headers = {}
        for line in self.headers.toPlainText().splitlines():
            if ":" in line:
                key, value = line.split(":", 1); headers[key.strip()] = value.strip()
        source = replace(result.source, name=self.name.text(), url_template=self.url.text(), scheme=Scheme(self.scheme.currentText()),
                         min_zoom=self.min_zoom.value(), max_zoom=self.max_zoom.value(), role=Role(self.role.currentData()),
                         subdomains=[x.strip() for x in self.subdomains.text().replace(";", ",").split(",") if x.strip()],
                         attribution=self.attribution.text(), headers=headers, opacity=self.opacity.value() / 100)
        return replace(result, source=source)

    def probe(self):
        rows = self._selected_source_rows()
        if not rows: return
        result = self._edited(self.model.results[rows[0]])
        if result.source: self._run(probe_source, lambda probe: QMessageBox.information(self, "Проверка", f"{probe.message}\nHTTP: {probe.status or '—'}\nТип: {probe.content_type or '—'}\nРазмер: {probe.size} байт\nВремя: {probe.elapsed_ms} мс"), result.source)

    def export_selected(self):
        rows = self._selected_source_rows()
        if not rows: return
        folder = QFileDialog.getExistingDirectory(self, "Папка результата")
        if not folder: return
        self.output_folder = Path(folder); exported = []
        for pos, row in enumerate(rows):
            result = self._edited(self.model.results[row]) if pos == 0 else self.model.results[row]
            if result.can_export: exported.append(export_result(result, folder))
        QMessageBox.information(self, "Экспорт", f"Экспортировано файлов: {len(exported)}")

    def open_output(self):
        if self.output_folder: QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.output_folder)))

    def copy_report(self):
        rows = self._selected_source_rows()
        report = [self.model.results[row].as_dict() for row in rows] if rows else [item.as_dict() for item in self.model.results]
        QApplication.clipboard().setText(json.dumps(report, ensure_ascii=False, indent=2))


def configure_logging():
    base = Path(os.getenv("LOCALAPPDATA", Path.home())) / "THS2" / "SasConverter" / "logs"; base.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(filename=base / "converter.log", level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", encoding="utf-8")


def main() -> int:
    configure_logging(); app = QApplication(sys.argv); window = MainWindow(); window.show(); return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
