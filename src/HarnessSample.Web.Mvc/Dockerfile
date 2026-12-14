FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build

RUN dotnet tool install -g Microsoft.Web.LibraryManager.Cli
RUN ln -s ~/.dotnet/tools/libman /usr/local/bin/libman

WORKDIR /src
COPY ["src/HarnessSample.Web.Mvc/HarnessSample.Web.Mvc.csproj", "src/HarnessSample.Web.Mvc/"]
COPY ["src/HarnessSample.Web.Core/HarnessSample.Web.Core.csproj", "src/HarnessSample.Web.Core/"]
COPY ["src/HarnessSample.Application/HarnessSample.Application.csproj", "src/HarnessSample.Application/"]
COPY ["src/HarnessSample.Core/HarnessSample.Core.csproj", "src/HarnessSample.Core/"]
COPY ["src/HarnessSample.EntityFrameworkCore/HarnessSample.EntityFrameworkCore.csproj", "src/HarnessSample.EntityFrameworkCore/"]
WORKDIR "/src/src/HarnessSample.Web.Mvc"
RUN dotnet restore 

WORKDIR /src
COPY ["src/HarnessSample.Web.Mvc", "src/HarnessSample.Web.Mvc"]
COPY ["src/HarnessSample.Web.Core", "src/HarnessSample.Web.Core"]
COPY ["src/HarnessSample.Application", "src/HarnessSample.Application"]
COPY ["src/HarnessSample.Core", "src/HarnessSample.Core"]
COPY ["src/HarnessSample.EntityFrameworkCore", "src/HarnessSample.EntityFrameworkCore"]
WORKDIR "/src/src/HarnessSample.Web.Mvc"
RUN libman restore
RUN dotnet publish -c Release -o /publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0
EXPOSE 80
WORKDIR /app
COPY --from=build /publish .
ENTRYPOINT ["dotnet", "HarnessSample.Web.Mvc.dll"]
