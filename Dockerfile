FROM public.ecr.aws/lambda/python:3.12

COPY requirements.txt ${LAMBDA_TASK_ROOT}/
RUN pip install --no-cache-dir -r ${LAMBDA_TASK_ROOT}/requirements.txt

COPY src/portal_bridge ${LAMBDA_TASK_ROOT}/portal_bridge
COPY fixtures ${LAMBDA_TASK_ROOT}/fixtures

CMD ["portal_bridge.lambda_handler.lambda_handler"]
