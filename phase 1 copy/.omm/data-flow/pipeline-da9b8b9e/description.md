# مراحل NormalizationPipeline

ترتيب _write: register_agents → store_events_batch → find_payloads → touch_agents → publisher.publish → مغادرة unit_of_work واعتماد DB. التكرار المطابق لا ينشر مجدداً.
