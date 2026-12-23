SELECT lower(u.user_attribute_schema_name) AS attribute_name,
       u.user_attribute_schema_type AS user_type,
       g.group_attribute_schema_type AS group_type
FROM user_attribute_schema AS u
JOIN group_attribute_schema AS g
  ON lower(u.user_attribute_schema_name) = lower(g.group_attribute_schema_name)
WHERE u.user_attribute_schema_type IS DISTINCT FROM g.group_attribute_schema_type
ORDER BY 1, 2, 3;
