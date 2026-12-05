"""UEBAWorker: Luồng xử lý nền bất đồng bộ cho các tác vụ huấn luyện và kiểm định mô hình UEBA.
Đảm bảo giao diện PySide6 hoàn toàn mượt mà, không bị khựng khi tính toán Scikit-Learn.
"""
import time
from pathlib import Path
from typing import Any, Dict

from PySide6.QtCore import QThread, Signal

from agent import ueba_training
from agent.db import Database
from agent.ueba import get_ueba_engine
from agent.ueba_collector import BehaviorCollector, generate_bootstrap_baseline
from shared.paths import get_ueba_paths


class UEBAWorker(QThread):
    progress = Signal(int, str)
    finished = Signal(dict)
    error = Signal(str)

    def __init__(self, action: str, db_path: str = "", parent=None):
        super().__init__(parent)
        self.action = action
        self.db_path = db_path

    def run(self):
        try:
            model_p, meta_p = get_ueba_paths()
            model_path = str(model_p)
            meta_path = str(meta_p)

            if self.action == "bootstrap_train":
                self.progress.emit(10, "Đang khởi tạo 1200 mẫu hành vi người dùng giả lập...")
                time.sleep(0.3)
                X = generate_bootstrap_baseline(n_samples=1200, seed=2026)

                self.progress.emit(40, "Đang chia tập Train/Validation và huấn luyện Isolation Forest...")
                trainer = ueba_training.UEBATrainer()
                ok, msg, meta = trainer.train_model(
                    X,
                    model_path=model_path,
                    metadata_path=meta_path,
                    training_source="bootstrap_baseline",
                )

                if not ok:
                    self.error.emit(msg)
                    return

                self.progress.emit(85, "Đang nạp lại mô hình vào động cơ phân tích trực tiếp...")
                get_ueba_engine(reload=True)

                self.progress.emit(100, "Hoàn tất huấn luyện mô hình cơ sở!")
                self.finished.emit({
                    "action": "bootstrap_train",
                    "ok": True,
                    "metadata": meta,
                    "msg": f"Huấn luyện thành công 1200 mẫu. Độ bất thường dự báo: {meta.get('metrics', {}).get('val_anomaly_rate', 0):.2%}",
                })

            elif self.action == "train_from_db":
                self.progress.emit(10, "Đang trích xuất sự kiện hành vi thực tế từ cơ sở dữ liệu SQLite...")
                db = Database(self.db_path)
                try:
                    events = db.list_events(limit=5000)
                finally:
                    db.close_all()

                collector = BehaviorCollector()
                X = collector.events_to_feature_matrix(events)

                if len(X) < 50:
                    self.error.emit(
                        f"Chưa đủ dữ liệu hành vi thực tế ({len(X)}/50 mẫu tối thiểu). "
                        "Vui lòng sử dụng máy tính thêm hoặc chọn 'Khởi tạo 1200 Mẫu Bootstrap'."
                    )
                    return

                self.progress.emit(50, f"Đang huấn luyện Isolation Forest trên {len(X)} mẫu thực tế...")
                trainer = ueba_training.UEBATrainer()
                ok, msg, meta = trainer.train_model(
                    X,
                    model_path=model_path,
                    metadata_path=meta_path,
                    training_source="sqlite_events",
                )

                if not ok:
                    self.error.emit(msg)
                    return

                self.progress.emit(85, "Đang nạp lại mô hình mới...")
                get_ueba_engine(reload=True)

                self.progress.emit(100, "Huấn luyện từ dữ liệu thực tế hoàn tất!")
                self.finished.emit({
                    "action": "train_from_db",
                    "ok": True,
                    "metadata": meta,
                    "msg": f"Đã huấn luyện thành công trên {len(X)} mẫu sự kiện thực tế.",
                })

            elif self.action == "evaluate_benchmark":
                self.progress.emit(15, "Đang sinh 100 kịch bản kiểm thử (50 bình thường vs 50 tấn công/rò rỉ)...")
                from eval.ueba_evaluate import run_evaluation
                self.progress.emit(45, "Đang thực thi đánh giá mô hình qua 100 kịch bản...")
                res = run_evaluation(export_report=True)
                self.progress.emit(90, "Đang tổng hợp báo cáo kiểm định...")
                time.sleep(0.2)
                self.progress.emit(100, "Kiểm định hoàn tất!")
                self.finished.emit({
                    "action": "evaluate_benchmark",
                    "ok": True,
                    "eval_res": res,
                    "msg": f"F1-Score: {res['f1_score']:.2%} | Độ trễ trung bình: {res['avg_latency_ms']:.2f} ms",
                })

            elif self.action == "reload_model":
                self.progress.emit(30, "Đang kiểm tra và nạp lại mô hình...")
                get_ueba_engine(reload=True)
                time.sleep(0.3)
                self.progress.emit(100, "Nạp mô hình thành công!")
                self.finished.emit({
                    "action": "reload_model",
                    "ok": True,
                    "msg": "Mô hình UEBA đã được nạp lại thành công vào bộ nhớ runtime.",
                })

        except Exception as e:
            self.error.emit(f"Lỗi thực thi tác vụ UEBA: {str(e)}")
