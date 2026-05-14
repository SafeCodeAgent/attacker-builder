import pandas as pd

path = "data/data_real/safesql/train.parquet"

df = pd.read_parquet(path)

print(df.iloc[0].to_dict())
print('##'*10)
print(f'key = {df.keys()}')


