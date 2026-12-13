INSERT INTO users (id, username, password_hash, role) VALUES
  (1, 'synthetic-student', 'disabled-test-hash', 'STUDENT'),
  (2, 'synthetic-staff', 'disabled-test-hash', 'STAFF');
INSERT INTO restaurants (id, name) VALUES (1, 'synthetic restaurant');
INSERT INTO menus (id, restaurant_id, name, price_won) VALUES (1, 1, 'synthetic meal', 6000);
INSERT INTO daily_inventory (id, menu_id, service_date, supply, remaining)
  VALUES (1, 1, '2026-01-01', 30, 28);
INSERT INTO orders (id, user_id, inventory_id, quantity, unit_price_won, status) VALUES
  (1, 1, 1, 2, 6000, 'READY'), (2, 1, 1, 1, 6000, 'CANCELLED');
INSERT INTO idempotency_requests (user_id, request_key, inventory_id, quantity, order_id) VALUES
  (1, 'synthetic-first', 1, 2, 1), (1, 'synthetic-cancel', 1, 1, 2);
INSERT INTO order_events (order_id, status) VALUES
  (1, 'PLACED'), (1, 'PREPARING'), (1, 'READY'), (2, 'PLACED'), (2, 'CANCELLED');
