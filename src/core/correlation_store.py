"""Optional dedicated DynamoDB index. Keys are strings, TTL is Unix seconds."""

import os


class DynamoIndex:
    def __init__(self, table):
        self.table = table

    def record(self, partition, incident, expires_at):
        from boto3.dynamodb.conditions import Key

        self.table.put_item(
            Item={"entity": partition, "iid": incident["incident_id"], "incident": incident, "expires_at": expires_at}
        )
        query = {"KeyConditionExpression": Key("entity").eq(partition), "ConsistentRead": True}
        while True:
            page = self.table.query(**query)
            yield from page["Items"]
            if not page.get("LastEvaluatedKey"):
                return
            query["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def correlation_store():
    name = os.getenv("CORRELATION_TABLE")
    if not name:
        return None
    import boto3

    return DynamoIndex(boto3.resource("dynamodb").Table(name))
