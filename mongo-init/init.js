db = db.getSiblingDB('ids');

db.createCollection('packets');
db.createCollection('alerts');

db.packets.createIndex({ timestamp: -1 });
db.packets.createIndex({ src_ip: 1 });
db.packets.createIndex({ protocol: 1 });
db.packets.createIndex({ dst_port: 1 });

db.alerts.createIndex({ timestamp: -1 });
db.alerts.createIndex({ severity: 1 });
db.alerts.createIndex({ rule: 1 });
db.alerts.createIndex({ src_ip: 1 });

print('IDS database and indexes created');
