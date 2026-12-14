# shadowapi

Shadow API discovery from traffic vs declared spec。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

Path normalization collapses digit/uuid segments to {id} before comparison. / Security enforcement is checked from the log's auth field, not from the spec declaration alone.

## 三步跑通

```bash
cd shadowapi
python -m pip install -e .
python -m shadowapi --spec config/example-spec.json --log config/example.log
python -m shadowapi --spec config/example-spec.json --log config/example.log --format json
python -m shadowapi --spec config/example-spec.json --log config/example.log --fail-on critical
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制退出码。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- Path normalization collapses digit/uuid segments to {id} before comparison.
- Security enforcement is checked from the log's auth field, not from the spec declaration alone.
- Declared-but-never-observed paths are emitted as info, closing the coverage side of the loop.

## 许可

MIT
