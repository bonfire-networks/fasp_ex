Application.put_env(:fasp_ex, :tesla_adapter, Tesla.Mock)
Application.put_env(:fasp_ex, :adapter, Fasp.TestAdapter)
Logger.configure(level: :error)

ExUnit.start()
