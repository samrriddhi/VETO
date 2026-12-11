TASKS = configure models up migrate serve dashboard test integration seed train evaluate verify-chain demo doctor
.PHONY: $(TASKS)
$(TASKS):
	python tasks.py $@
