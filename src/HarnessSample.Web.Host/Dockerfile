FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build

WORKDIR /src
COPY ["src/HarnessSample.Web.Host/HarnessSample.Web.Host.csproj", "src/HarnessSample.Web.Host/"]
COPY ["src/HarnessSample.Web.Core/HarnessSample.Web.Core.csproj", "src/HarnessSample.Web.Core/"]
COPY ["src/HarnessSample.Application/HarnessSample.Application.csproj", "src/HarnessSample.Application/"]
COPY ["src/HarnessSample.Core/HarnessSample.Core.csproj", "src/HarnessSample.Core/"]
COPY ["src/HarnessSample.EntityFrameworkCore/HarnessSample.EntityFrameworkCore.csproj", "src/HarnessSample.EntityFrameworkCore/"]
WORKDIR "/src/src/HarnessSample.Web.Host"
RUN dotnet restore 

WORKDIR /src
COPY ["src/HarnessSample.Web.Host", "src/HarnessSample.Web.Host"]
COPY ["src/HarnessSample.Web.Core", "src/HarnessSample.Web.Core"]
COPY ["src/HarnessSample.Application", "src/HarnessSample.Application"]
COPY ["src/HarnessSample.Core", "src/HarnessSample.Core"]
COPY ["src/HarnessSample.EntityFrameworkCore", "src/HarnessSample.EntityFrameworkCore"]
WORKDIR "/src/src/HarnessSample.Web.Host"
RUN dotnet publish -c Release -o /publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0
EXPOSE 80
WORKDIR /app
COPY --from=build /publish .
ENTRYPOINT ["dotnet", "HarnessSample.Web.Host.dll"]
