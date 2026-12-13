SELECT
  (SELECT COUNT(*) FROM daily_inventory AS i
   WHERE i.supply <> i.remaining + COALESCE((
     SELECT SUM(o.quantity) FROM orders AS o WHERE o.inventory_id = i.id AND o.status <> 'CANCELLED'
   ), 0))
  + (SELECT COUNT(*) FROM orders AS o WHERE NOT EXISTS (
       SELECT 1 FROM idempotency_requests AS r WHERE r.order_id = o.id
         AND r.user_id = o.user_id AND r.quantity = o.quantity AND r.inventory_id = o.inventory_id
     ))
  + (SELECT COUNT(*) FROM idempotency_requests WHERE order_id IS NULL)
  + (SELECT COUNT(*) FROM orders AS o WHERE NOT EXISTS (
       SELECT 1 FROM order_events AS e WHERE e.order_id = o.id AND e.status = 'PLACED'
     ))
  + (SELECT COUNT(*) FROM orders AS o WHERE NOT EXISTS (
       SELECT 1 FROM order_events AS e WHERE e.order_id = o.id AND e.status = o.status
     )) AS violations;
