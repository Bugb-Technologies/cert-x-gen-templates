# Kafka authentication fixture

`kafka_fixture_broker.py` is a small stand-in for a Kafka listener. Its switches set
the login, what an anonymous client may do, the protocol age and TLS separately, so
one file reaches every verdict of the two checks in `templates/messaging/kafka/`.

```bash
./prove.sh    # about 40 seconds; exit 0 = every case holds
```

The case that matters most is `--login sasl`: Kafka answers `ApiVersions` before login
by design, and the check used to read that answer as access.

The stand-in copies behaviour observed on Apache Kafka 4.4.0, 3.9.1 and 2.2.2. After
changing how a template reads the protocol, run it against a real broker as well.
